# How the redactor works

If a ref is missing, check [when the broker reloads values](#the-value-set-is-everything-the-keeper-manages) and [which values it refuses](#length-limits). If output is slow to appear, see [how much text the redactor buffers](#streaming-buffer). The implementation is in [internal/redact](../internal/redact).

## The value set is everything the keeper manages

The broker checks output against every managed value, even when the command requests none. For example, a managed host can print its own configuration over `ssh` and include the password from the sops file. A grep across a log file can find the same value.

The broker fetches the full set at startup and whenever a file's fingerprint changes. If it couldn't reach the keeper on the last attempt, it retries even if the files are unchanged. Otherwise it could keep an empty set and redact nothing.

Each `run` uses a single snapshot of the store for injection, health checks and redaction. A refresh during execution does not change that run's matcher.

Only the keeper can read the secrets directory, so it supplies the file fingerprints. Requests trigger the checks. The first managed-store check after the one-second refresh interval detects new files without a daemon restart.

The same set includes `[[secret.link]]` values, but the broker checks them more often:

| Source            | When it is re-read                                                                                                                                                                                  |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| the managed store | Requests trigger a fingerprint check at most once a second ([not a key](configuration.md#what-is-not-a-key-at-all)). A linked-file change or explicit `refresh` also reloads the store.             |
| a linked file     | Each refresh checks the fingerprint and reloads the file if its mtime or size changed. If the keeper was unreachable, the broker skips this check and retries the fetch on the one-second interval. |

Another tool can rotate a linked credential on a schedule the operator doesn't control. Waiting a second to check could leave the new value unprotected for that long. Linking protects a credential the agent could otherwise read directly: once the value is in the set, the redactor removes it from brokered output.

## Why a PTY and not a pipe

Programs behave differently when stdout is not a terminal: colour, progress meters and buffering all change. More important, **a process can write straight to `/dev/tty`**, which stdout redirection does not capture. `ssh` and `sudo` do this for password prompts.

The child gets a PTY for stdout and stderr but no controlling terminal. It cannot open `/dev/tty`. Programs that fall back to stderr send their prompts through the redactor. `internal/execserver` tests that the open fails and that stderr is still captured. The end-to-end suites verify both on a real host: `check-ssh.sh` checks the failed open and `check-wrap.sh` checks that a value on stderr comes back as a token.

The broker creates the PTY pair, passes the _slave_ over `SCM_RIGHTS` and keeps the master. The redactor reads directly from the child, but stdout and stderr arrive merged.

Stdin defaults to `/dev/null` so the child sees EOF immediately. Reading from the PTY would block because nothing writes to the master. With `-i`, a separate pipe feeds only the program's stdin. It cannot answer a credential prompt on the terminal.

## The pipeline, in order

The numbers below group related cases. After stripping ANSI escapes (stage 1), the matcher checks for values hidden by escapes (stage 4), then values split across lines (stage 3), then plain text (stage 2). Stages 5 to 7 cover streaming, length limits and tokens.

### 1. Strip ANSI escapes

A colour code inside a value can prevent a literal match without changing the visible text (`hunte\x1b[32mr2-correct-horse`). The response contains the stripped text.

An escape can span two reads. The stream buffers an incomplete sequence if it starts within 64 characters of the point where the stream would otherwise split. For an OSC, DCS, SOS, PM or APC that starts further back and is still open, the redactor strips the two-character escape and treats the body as ordinary text, matching any values in it. A one-shot redaction of the complete sequence removes the body too.

A zero-width separator between characters (`U+200B`, `U+200D`, `U+2060`, `U+00AD`) can also leave a value looking unchanged. The redactor preserves these characters, so it misses values written that way. Removing soft hyphens and joiners would corrupt ordinary text in languages that use them. Inserting them into a value is a deliberate transformation, like `| rev`.

Escalation prompts and `faramir logs` also rely on this stage to remove CSI, OSC and most C0 controls. Three cases still need special handling:

- A bare `\r` remains because only CRLF is normalised. It moves the cursor back so the rest of the line can overwrite earlier text.
- `ESC` remains if the next byte falls outside `@-Z` and `\-_`, except in `ESC (`/`ESC )` charset selections, which are stripped. For example, `ESC c` resets the terminal and clears scrollback in many emulators.
- C1 controls `U+0080` to `U+009F` remain. The patterns recognise CSI as `ESC [` but miss its single-character form, `U+009B`, which some terminals also treat as CSI.

[internal/termsafe](../internal/termsafe/termsafe.go) renders all three safely before they reach a terminal. If this stage strips fewer sequences, termsafe must handle more.

### 2. Match an expanded value set

The redactor covers common encodings in tool output. The list is deliberately limited, so an agent can still evade redaction.

| Variant                                                                                                                                          | Produced by                                                                                                                                    |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| raw                                                                                                                                              | anything                                                                                                                                       |
| base64, padded and unpadded                                                                                                                      | `\| base64`, JSON payloads                                                                                                                     |
| base64 URL-safe, padded and unpadded                                                                                                             | JWTs, signed URLs                                                                                                                              |
| base64 in either alphabet, with the value anywhere in a longer input                                                                             | `Authorization: Basic`, which encodes `user:value`; a JSON document encoded as a whole                                                         |
| base32, padded and unpadded                                                                                                                      | TOTP seeds, `otpauth://` URIs, some token formats                                                                                              |
| hex, lower and upper case, contiguous                                                                                                            | `xxd -p`, `hexdump -ve '/1 "%02x"'`, Python's `bytes.hex()`, hex BLOB columns                                                                  |
| percent-encoding with the `quote(safe="")`, `encodeURIComponent` and `encodeURI` safe sets, upper- or lower-case hex and `%20` or `+` for spaces | any URL or form body carrying a credential                                                                                                     |
| JSON strings with non-ASCII characters in UTF-8 or lower-case `\uXXXX` escapes (surrogate pairs for astral runes), both with and without `\/`    | `-vvv` output, API responses, Go's `encoding/json`, including its default HTML escaping of `&`, `<` and `>`, `json.dumps`, PHP's `json_encode` |
| shell single-quoted, both the `'\''` and `'"'"'` escapes                                                                                         | `set -x` traces, Python's `shlex.quote`                                                                                                        |
| shell double-quoted (`\\`, `\$`, `` \` ``, `\"`)                                                                                                 | `set -x` traces                                                                                                                                |
| all the variants above for the stripped value, if it still meets the policy after stage 1                                                        | a stored value whose CRLF, control or escape changes during stripping                                                                          |

The child chooses its own output encoding. The redactor will never cover backslash re-quoting by tools such as `printf %q` or Python's `repr`, or deliberate transformations (`\| rev`, `\| tr a-z A-Z`, a hash).

Base64 turns three bytes into four characters, so a value inside a longer input has three possible alignments. In each, the redactor matches only the characters determined entirely by the value. Characters that also encode bits of a neighbouring byte remain in the output. They can reveal at most four bits of the value's first byte and four of its last. An eligible 8-byte value gives 10 matching characters in every alignment, enough to meet `[secret] min_length`.

For base32, the redactor encodes the value alone. It can match a value inside a longer input only if the value starts on a 5-byte boundary and either ends the input or spans a multiple of 5 bytes.

Hex must be contiguous. The redactor cannot cover every separator a tool might choose. For example, `od -An -tx1` and `hexdump -C` separate bytes with spaces, `hexdump` with no arguments prints byte-swapped 16-bit words, and `openssl x509 -text` uses colons.

The redactor deliberately excludes HTML and XML entity escaping. Each encoding in the table has a predictable set of spellings. Entity encoders can choose named, decimal or hexadecimal forms and decide which characters to escape. For example, `&#112;` is as valid as a plain `p`. A list tailored to one encoder would give a false impression of coverage for others.

### 3. Match renderings wrapped across lines

`base64` wraps at 76 columns, and `fold` can wrap the raw value or any variant. A line-by-line search misses a value split this way. The redactor checks all variants against text with the line breaks removed, then maps matches back to the original text. This pass accepts only matches that cross a line break.

This pass removes only `\n` and a bare `\r`. If a formatter **indents** a continuation, the leading whitespace still separates the fragments and prevents a match. `pr` does this, as does `openssl -text` for nested fields. Removing indentation would join unrelated words across every indented break and corrupt more output than it would protect.

Two unrelated words on consecutive lines can still match a low-entropy value. As with the length gate, the redactor favours a false match over a leak. The token replaces the entire match, including the break, so the lines join. If `password` is a managed value, `"the pass\nword list is here"` comes back as `"the «SECRET:ref» list is here"`.

When a stored value **already** spans lines, a whole-value match requires the lines to stay together. Ordinary tools can separate them or print just one:

| What the tool does | Between the lines                                  |
| ------------------ | -------------------------------------------------- |
| `cat -n`, `nl`     | a line number and a tab                            |
| `grep -n`          | a line number and a colon                          |
| `sed 's/^/    /'`  | the added indentation                              |
| `sed -n 2p`        | nothing, because only one line is printed          |
| unquoted `$VAR`    | one space after word splitting removes the newline |

To cover these ordinary transformations, the redactor registers each eligible line separately. The tools above leave individual lines intact. The redactor also registers the whole value with the newlines replaced by common shell and formatter separators.

Each line must meet the same `[secret] min_length` as a single-line value to qualify on its own. This can leave parts of a multi-line value unprotected. For most values the extra whole-value variants duplicate the per-line coverage. If every line is too short, only whole-value matches are possible, and the lines must stay together.

### 4. Match values that stage 1 removed

Stage 1 removes entire escape sequences. If an introducer has no terminator of its own, the sequence can include part or all of the value that follows:

| Bytes immediately before the value                       | Part of the value removed                                                                                                                                                              |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ESC [`, with any parameters (CSI)                       | any leading parameter bytes (`0-?`, which includes digits), then any in space to `/`, then one byte in `@-~` (all letters and some punctuation). Nothing if that last byte is missing. |
| `ESC` alone                                              | the first byte, if it is in `@-Z` or `\-_`                                                                                                                                             |
| `ESC (` or `ESC )`                                       | the first byte, if it is `B`, `0`, `U` or `K`                                                                                                                                          |
| `ESC ]` (OSC)                                            | all of it if the next `BEL` or `ESC` is a `BEL` or starts an `ST`                                                                                                                      |
| `ESC P`, `ESC X`, `ESC ^` or `ESC _` (DCS, SOS, PM, APC) | all of it if the next `ESC` starts an `ST`                                                                                                                                             |

For example, `ESC [` before `hunter2` forms a sequence ending in `h`. Stage 2 would see only `unter2` and miss the match. An OSC that starts before a value and ends after it removes the entire value.

The bytes are indistinguishable from a genuine escape sequence. Whenever stage 1 removes one, the redactor builds a second view. It normalises CRLF and removes only `ESC` and stray controls, keeping every other byte of each sequence. This keeps the value contiguous even if some of its bytes were part of the sequence. Bytes from a genuine sequence remain beside the value without interfering with the match.

This pass accepts only matches unique to that view. In the output, the token replaces whatever remains of the value. If nothing remains, the token appears where the sequence was. Text without escape sequences needs no extra scan for them.

This can happen by accident. `run` merges stdout and stderr onto one PTY, so a partial colour sequence on one stream can immediately precede a credential on the other.

<a id="streaming-buffer"></a>

### 5. Stream with an overlap buffer

Each `Feed` buffers a tail of raw, unredacted text. `Flush` releases it. The buffer allows for the longest rendering plus 16 extra runes in case quoting expands the text at a chunk boundary. Newlines don't count towards that length, so even a base64 value wrapped across many lines stays in the buffer until all its characters arrive.

The redactor chooses the boundary in the raw text, never inside or immediately after an escape sequence. If a sequence includes part of a value, the redactor strips it again with the rest of the value on the next chunk. Only matches in the emitted prefix count, so rescanning the tail cannot count a match twice.

Streaming produces byte-for-byte identical output to a single pass, subject to the open-sequence limit in stage 1 and two more constraints:

- If a chunk ends partway through a multibyte rune, the redactor keeps the partial bytes until the rest arrive. If the rune is still incomplete at `Flush`, those bytes count as invalid.
- The buffer holds up to about a million runes so blank lines cannot make it grow indefinitely. If padding pushes a wrapped rendering past that cap, the redactor emits it too early and misses the match.

**One redactor has to span the whole stream** to match values split across chunks. The broker uses one redactor per PTY. `faramir redact` sends all chunks of an input over one connection using [`more`](protocol.md#redact-and-streaming-it).

When reading standard input, `faramir redact` sends a chunk as soon as it fills or after a short pause in output. `faramir redact -- command` sends one only when it fills or the output ends. Without the pause rule, a line from a background command could wait indefinitely for a development server to fill a chunk or exit. Chunks sent after a pause still carry `more`, so the broker releases the buffered tail only on the final chunk.

**An idle flush limits how long the client waits to send a chunk.** The broker returns only the text before the buffered tail. Hex doubles a value's length and percent-encoding can triple it, so the tail is two to three times the longest managed value, plus the margin. The stream lags by that many characters regardless of output speed. Shorter streams show nothing until they end.

**The longest value the host manages determines the lag** regardless of the flush interval:

| Longest managed value | A stream printing one 30-byte line a second         | One 300-byte line a second |
| --------------------- | --------------------------------------------------- | -------------------------- |
| ~46 B                 | starts after a few lines, then trails by about four | arrives as it is printed   |
| 4 KiB                 | minutes behind                                      | about half a minute behind |

The same lag applies to background commands using `wrap.sh --stream`. It also determines what the caller keeps if the broker is lost mid-stream. The chunks already emitted stay, but if all the output still fits in the buffer, nothing has reached the caller yet.

One long value affects every stream on the host. When you can store it another way, keep a multi-line key, a PEM or a `[[secret.link]]` read as `text` out of the managed set.

<a id="length-limits"></a>

### 6. Refuse values that are too short or too long

Short passwords can match unrelated output. If `cat` is a secret, the redactor changes "concatenate". The broker **refuses values below [`[secret] min_length`](configuration.md#what-a-flag-sets) at load time**. It never stores, lists or injects them.

An ordinary word can meet the length requirement and still match unrelated output. A ref holding `production` replaces that word with a token everywhere, which can make a working command look broken. The agent can also guess a value from the token's position because it chooses the surrounding text. This makes the redactor itself [an oracle](design.md#what-this-gives-up). Keep usernames, hostnames and path components out of the managed set. They are rarely secret.

Two fixed upper limits apply at load time. First, the broker refuses values of **16 KiB** or more. This keeps values small enough to inject on Linux, which limits each environment variable to 128 KiB.

The second limit applies to the combined size of a value's renderings. The redactor registers all renderings of all values in one automaton, which uses about 21 bytes of broker memory per byte registered:

| Value                                                                   | Registers per byte of value | Memory per byte of value |
| ----------------------------------------------------------------------- | --------------------------- | ------------------------ |
| a single-line token                                                     | about 13 bytes              | about 0.25 KB            |
| a multi-line key or PEM (each line plus a copy for each line separator) | about 160 bytes             | about 3.5 KB             |

The broker refuses a value if its renderings total more than **16 MiB**. No known value under 16 KiB reaches this limit. Even the largest sets of renderings tested stay under 4 MiB. A PEM near 16 KiB uses about 35 to 60 MB. The cost per byte drops just below the limit, because a copy whose line separators push it to 16 KiB or more is not registered.

The 16 KiB limit accommodates the intended credentials, including SSH private keys, TLS chains, kubeconfigs with embedded CAs and API tokens. For larger credentials, keep the file and use [`faramir block add --path`](operating.md#blocked-paths-and-commands). This blocks the agent's file tools while allowing a brokered command to use the file subject to the broker's read restrictions. `faramir link` cannot bypass the limit because linked values use the same automaton.

The broker's unit uses `MemoryMax` to limit the broker, including the **whole set**, to a share of host memory. If the set grows too large, the broker is killed before the host's OOM killer has to choose another process. `faramir doctor` reports the broker's memory use against this limit so you can see when the store is approaching it.

The length check limits accidental matches. Whoever chooses a credential is responsible for its strength. The redactor imposes no minimum entropy or distinct-character count, since even `password` could pass both checks. A long, low-entropy value such as `aaaaaaaa` matches any run of eight a's. This can corrupt the operator's output, but it avoids a leak.

The redactor's only check unrelated to length rejects values shaped like faramir's own `«SECRET:…»` token. No real credential uses this reserved format. Accepting it would cause the redactor to replace its own tokens.

**Refusal prevents injection only.** The redactor has no copy of a refused value. If it reaches output another way, it appears in plaintext. For that reason, only the operator gets the list of refused refs:

- The broker logs each refused ref at load time. `faramir broker --check` lists them under `secrets.not_redactable` and exits non-zero.
- `faramir status` gives only a count under `degraded`.
- `faramir refs` omits them, reports the count on stderr and exits `1`.

Lengthen the secret rather than lowering the threshold.

### 7. Replace matches with stable tokens

A secret has the same token, such as `«SECRET:home/router/admin»`, across responses and sessions. If two refs hold the same value, the redactor keeps the first ref in name order. Both share its token, which stays the same across restarts. Guillemets almost never occur in tool output.

## What comes back is text, not bytes

Stage 1 normalises output the same way for `faramir run` and a `faramir redact` stream.

| Byte                                            | What arrives                                                |
| ----------------------------------------------- | ----------------------------------------------------------- |
| `\t`, `\n`, a bare `\r`                         | kept, CRLF normalised to `\n`                               |
| every other C0 control except `ESC`, and `\x7f` | dropped                                                     |
| an `ESC` outside any recognised sequence        | kept, and rendered by termsafe before it reaches a terminal |
| a byte that is not valid UTF-8                  | `U+FFFD`, which is three bytes                              |
| an ANSI escape sequence                         | removed without changing the surrounding text               |

Do not use this output for binary data. The same processing that catches values interrupted by colour codes can expand random bytes and corrupt a piped archive so it won't open.

The output alone won't tell you that bytes were replaced. As with truncation, `run` reports replacements on stderr even with `--quiet`, which suppresses the redaction summary and a successful run's `log_id`:

```text
faramir run: 1735 non-text byte(s) replaced; log_id=...
```

The count includes only replaced bytes. Stripped colour escapes are common in text, while invalid bytes suggest binary output. If you redirect stdout to a file, the notice stays on stderr and adds nothing to the file.

## The age key is not in the value set

The broker never passes the key to a child. The executor's uid cannot read the key (`0400 faramir-keeper`) or open the keeper's socket. An approved escalation to root can bypass file modes, so the broker also refuses commands that name faramir's own directories.

The rule "no child prints the age key" depends on access controls. Even if the matcher covered the key, it could only check output. A child with access to the key could write it to a file.

## The audit log is redacted too

The broker records output _after_ redaction, so the log contains the same tokens the agent saw. It also redacts `argv` on receipt because a caller can put a value there even though the broker never does. Without redaction, the log would be the only place the system writes plaintext credentials to disk, with no bound on the amount. Backups and log shippers can copy files from `/var/log` without preserving the `0600` mode.

The log cannot tell you whether a matched value was current or stale. Compare the ref at the source. If a value refused at load reaches the output or `argv`, the log contains it in plaintext. `--check` names every such ref. The same applies to a value the broker never loaded, and the log keeps any transformation the matcher does not recognise.

## Deliberately not done

- **No hashing or fuzzy matching.** The set of possible transformations is unbounded, so the threat model excludes deliberate transformations.
- **No redaction of the request.** The agent chooses what it sends.
- **No reversal of a token.** Faramir never converts `«SECRET:ref»` back to a value, even for the operator.
