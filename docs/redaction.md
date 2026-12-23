# How the redactor works

The code is in [internal/redact](../internal/redact). Each stage below exists for a specific case, and that case is stated with it.

## The value set is everything the keeper manages

A credential can reach the output without being injected: a managed host printing its own configuration over `ssh` emits the password from the sops file whether or not that ref was injected, and a grep across a log file can find the same value.

So the broker holds every managed value, not the subset the current command names. It refetches:

- on startup
- when a file's fingerprint changes
- when the previous fetch could not reach the keeper. The files are unchanged in that case, so the poll would never notice, and an empty value set redacts nothing

Each `run` captures one value-set generation for injection, store health and
redaction. A refresh during execution does not change that run's matcher.

The fingerprints come from the keeper, not from the broker's own stat, because only the keeper can read the secrets directory. The next managed-store check after the one-second refresh interval picks up a new file without restarting the daemon. Checks happen on requests, not on a background timer.

`[[secret.link]]` values are in the same set, on a different clock:

| Source            | When it is re-read                                                                                                                                                                           |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| the managed store | Fingerprint poll at most once a second ([not a key](configuration.md#what-is-not-a-key-at-all)), on requests rather than a timer. A linked-file change or explicit `refresh` also reloads it |
| a linked file     | Fingerprinted on every refresh check; re-read when its mtime or size changes                                                                                                                 |

The difference is deliberate. A linked file changes when another tool rotates the credential, on a schedule the operator does not control. A value missing from the redactor for up to a second would be a gap the operator did not choose. That is the point of linking: the agent could read the file directly, and a value in the set is one a brokered command cannot print in the clear.

## Why a PTY and not a pipe

Programs behave differently when stdout is not a terminal: colour, progress meters and buffering all change. More important, **a process can write straight to `/dev/tty`**, which stdout redirection does not capture. `ssh` and `sudo` do this for password prompts.

The child gets a PTY for stdout and stderr and no controlling terminal. `/dev/tty` cannot be opened at all, so a prompt falls back to stderr, which the redactor is reading. `internal/execserver` tests that the open fails and that stderr is still captured. The end-to-end suites test the same on a real host: the open failing (`check-ssh.sh`) and stderr coming back as a token (`check-wrap.sh`).

The broker creates the PTY pair, passes the _slave_ over `SCM_RIGHTS` and keeps the master, so no relay sits between the child and the redactor. Stdin is `/dev/null`, which gives an immediate end of input; a child reading the PTY instead would block, because nothing writes to the master. Input a caller pipes in with `-i` goes on a separate pipe, not the PTY, and feeds only the program's stdin, so a credential prompt still cannot be answered. Cost: stdout and stderr arrive merged.

## The pipeline, in order

Stage 1 runs first, and stages 2 to 4 assume it has. Those three are passes of one matcher over three views of the stripped text, each taking only what its own view finds, so no order holds among them. The last three are properties of the matcher the first four use.

**1. Strip ANSI escapes.** A colour code spliced into a value defeats matching while rendering identically (`hunte\x1b[32mr2-correct-horse`). The response carries the stripped text. An escape can split across two reads, so the stream holds back a sequence that has not ended yet while it starts within 64 characters of where the stream would otherwise cut. An OSC, DCS, SOS, PM or APC still open further back than that is stripped as a two-character escape and its body is emitted as text, where a value in it is matched as text. A one-shot redaction of the same output removes that body with the sequence.

Only escapes are stripped. A zero-width separator spliced between the characters (`U+200B`, `U+200D`, `U+2060`, `U+00AD`) also renders identically and is not removed, so a value written that way is not matched. Two reasons: those characters are ordinary text in languages that use soft hyphens and joiners, so stripping them would corrupt real output; and writing a value that way takes deliberate crafting, which puts it in the same class as `| rev`.

This stage has a second consumer. CSI, OSC and the C0 controls are removed here, which is why an escalation prompt and `faramir logs` do not contain them. What it leaves: a bare `\r` (only CRLF is normalised); `ESC` followed by a byte outside `@-Z` and `\-_`, except the `ESC (`/`ESC )` charset selections, which are stripped; and the C1 controls `U+0080` to `U+009F`, since the patterns match CSI as `ESC [` while `U+009B` is the single-character form of the same introducer. [internal/termsafe](../internal/termsafe/termsafe.go) renders all three before any reaches a terminal, so narrowing what is stripped here widens what termsafe has to catch.

**2. Match an expanded value set.** Not exhaustive by design: an agent that _wants_ to defeat this can. These are the encodings ordinary tools produce by accident.

| Variant                                                                                                                                                  | Produced by                                                                                                                                    |
| -------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| raw                                                                                                                                                      | anything                                                                                                                                       |
| base64, padded and unpadded                                                                                                                              | `\| base64`, JSON payloads                                                                                                                     |
| base64 URL-safe, padded and unpadded                                                                                                                     | JWTs, signed URLs                                                                                                                              |
| base64 of a longer input holding the value, at any offset, in both alphabets                                                                             | `Authorization: Basic`, which encodes `user:value`; a JSON document encoded whole                                                              |
| base32, padded and unpadded                                                                                                                              | TOTP seeds, `otpauth://` URIs, some token formats                                                                                              |
| hex, lower and upper case, contiguous                                                                                                                    | `xxd -p`, `hexdump -ve '/1 "%02x"'`, Python's `bytes.hex()`, hex BLOB columns                                                                  |
| percent-encoded, in the `quote(safe="")`, `encodeURIComponent` and `encodeURI` safe sets, each in upper and lower hex, and with `%20` or `+` for a space | any URL or form body carrying a credential                                                                                                     |
| JSON string-escaped, with non-ASCII left as UTF-8 or escaped to lower-case `\uXXXX` (a surrogate pair for an astral rune), each with and without `\/`    | `-vvv` output, API responses, Go's `encoding/json`, including its default HTML escaping of `&`, `<` and `>`, `json.dumps`, PHP's `json_encode` |
| shell single-quoted, both the `'\''` and `'"'"'` escapes                                                                                                 | `set -x` traces, Python's `shlex.quote`                                                                                                        |
| shell double-quoted (`\\`, `\$`, `` \` ``, `\"`)                                                                                                         | `set -x` traces                                                                                                                                |
| every variant above of the value as stage 1 would leave it, where that stripped form still clears the policy                                             | a stored value carrying a CRLF, a control or an escape, which never appears in output the way it appears in the store                          |

Not covered, and never will be: backslash re-quoting, whether from `printf %q` or Python's `repr`, and any deliberate transform (`\| rev`, `\| tr a-z A-Z`, a hash). The child chooses its own output encoding.

Base64 turns three bytes into four characters, so a value inside a longer input is written one of three ways, depending on where it starts. All three are matched, each as the characters the value alone decides. A character at either end that also carries bits of the neighbouring byte is not part of the match and stays in the output: at most four bits of the value's first byte and four of its last. An 8-byte value keeps 10 characters in each alignment, so no alignment is shorter than `[secret] min_length` allows.

The base32 row is the encoding of the value alone. A value inside a longer base32 input is caught only where it starts on a 5-byte boundary of that input and either ends it or has a length that is a multiple of 5 bytes.

The hex row is the contiguous rendering, one byte after another. A dump that separates the bytes is a different string and is not covered: `od -An -tx1` and `hexdump -C` space them, `hexdump` with no arguments writes byte-swapped 16-bit words, and `openssl x509 -text` colons them. Each has a separator chosen by the tool, which is the same unbounded space the next paragraph describes.

HTML and XML entity escaping is deliberately not covered. Every encoding above has one spelling or a closed set of them, which is what makes enumerating it possible. Entity escaping has a named, a decimal and a hexadecimal form per character, and the encoder chooses which characters to escape at all: `&#112;` for a plain `p` is as valid as leaving it alone. A list of renderings would cover whichever producer it was written against and appear to cover the rest.

**3. A wrapped rendering needs a second pass.** `base64` wraps at 76 columns, and `fold` wraps the raw value and every other variant the same way. The rendering arrives with newlines inside it and matches nothing line by line. The redactor matches the whole variant set against a view with the line breaks removed and maps hits back to spans in the original. A guard keeps this pass to matches that straddle a break.

Only line breaks are removed: `\n` and a bare `\r`. A continuation the formatter **indents** keeps its leading whitespace between the fragments and is not caught. `pr`, and the nested fields of `openssl -text`, wrap that way. Collapsing indentation as well would join any two words straddling an indented break, corrupting more output than the wrapping it would catch.

Cost: a low-entropy value split across a line break can be redacted where its two halves were unrelated words. That fails toward redaction rather than toward a leak, as the length gate does. The token replaces the whole span including the break, so such a match also joins the two lines: with `password` managed, `"the pass\nword list is here"` comes back as `"the «SECRET:ref» list is here"`.

A value that **already** spans lines is the reverse case and needs the reverse treatment. Stage 3 rejoins a value one formatter broke apart; this is a value that arrived with newlines of its own, whose lines a tool then separates. The whole value matches only while its lines stay adjacent, and ordinary tools do not keep them adjacent:

| What the tool does | Between the lines                                   |
| ------------------ | --------------------------------------------------- |
| `cat -n`, `nl`     | a line number and a tab                             |
| `grep -n`          | a line number and a colon                           |
| `sed 's/^/    /'`  | the indent it adds                                  |
| `sed -n 2p`        | nothing: one line is printed and the other never is |
| unquoted `$VAR`    | one space, since word splitting removed the newline |

None of those is an attempt to defeat redaction, so they are matched. Two additions cover them. Each line of a multi-line value is registered as a rendering of its own, which every route above leaves intact whatever it puts between the lines. The whole value is also registered with its newlines rewritten to the separators a shell or a formatter substitutes. For most values this is redundant with the per-line needles; it is the only cover for a value whose lines are each too short to register.

Cost: a line under `[secret] min_length` is not registered on its own, so a multi-line value can be partly covered. That is the same gate a short single-line value meets. A value whose every line is short is matched only where its lines arrive adjacent.

**4. What stage 1 removed needs a second pass too.** Stage 1 strips a sequence whole. So a value written straight after an introducer with no terminator of its own becomes part of the sequence:

| Written straight before the value                        | What the sequence takes of it                                          |
| -------------------------------------------------------- | ---------------------------------------------------------------------- |
| `ESC [`, with any parameters (CSI)                       | the first byte, if it is in `@-~`: every letter and most punctuation   |
| `ESC` alone                                              | the first byte, if it is in `@-Z` or `\-_`                             |
| `ESC (` or `ESC )`                                       | the first byte, if it is `B`, `0`, `U` or `K`                          |
| `ESC ]` (OSC)                                            | all of it, when the next `BEL` or `ESC` after it is a `BEL` or an `ST` |
| `ESC P`, `ESC X`, `ESC ^` or `ESC _` (DCS, SOS, PM, APC) | all of it, when the next `ESC` after it is an `ST`                     |

`ESC [` before `hunter2` is a sequence ending in `h`, and the stripped text stage 2 would see reads `unter2`, which matches nothing. An OSC opened before a value and closed after it leaves nothing of the value in the stripped text.

Nothing in the bytes tells either apart from a real sequence, so the strip is correct and the miss happens in stage 2, which only has the stripped text. The redactor matches a second view: the text with only `ESC` and the stray controls removed, every other byte of every sequence kept, and CRLF normalised. A value is contiguous there whichever sequence took bytes of it, and a real sequence leaves its own bytes beside the value, which affects no match. A hit is mapped onto the emitted text: the token replaces what the sequence left of the value, or stands where the sequence stood when it left nothing. Only a match that view alone can find is taken, and the view is built only for text that had an escape sequence removed, so text carrying none is still scanned once.

`run` merges stdout and stderr onto one PTY, so this shape occurs without deliberate crafting: a partial colour sequence on one stream lands directly before a credential on the other.

**5. Stream with an overlap buffer.** A tail of the longest rendering plus 16, counted in non-newline runes, is held back on every `Feed` and released on `Flush`. Counting non-newline runes covers base64 line wrapping, which puts newlines inside a value: a rendering wrapped across any number of lines is held until all of its own characters have arrived. The 16 is a margin for quoting expansion at a chunk boundary. The tail is held raw and unredacted, and the boundary is chosen in the raw text, never inside or straight after an escape sequence, so a sequence that took bytes of a value is re-stripped with the rest of the value on the next chunk. A match is counted only where it lands in an emitted prefix, so re-scanning the tail cannot double-count, and a streamed redaction is byte-identical to a one-shot one short of the open-sequence bound in stage 1 and the two below. The hold has two bounds. A chunk ending inside a multibyte rune keeps the partial bytes until the rest arrives (or until `Flush`, where they count as invalid). The whole hold is capped at about a million runes, so a stream of blank lines cannot grow it without limit. A rendering padded past that cap is emitted rather than held, and is not caught once wrapped.

The buffer only covers a join it is on both sides of, so **one redactor has to span the whole stream**. The broker keeps one for the PTY it is reading. `faramir redact` gets one by sending every chunk of one input down one connection, which is what [`more`](protocol.md#redact-and-streaming-it) is for.

A streaming `faramir redact` sends a chunk when it has a chunk's worth or after a short idle. Without the idle, a backgrounded command that prints a line and then waits would hold that line until it produced a whole chunk or exited, which for a dev server is never. The idle chunk is still marked `more`, so the broker keeps holding the tail; only the last chunk releases it.

**The idle flush bounds when a chunk is sent, not when its bytes appear.** What comes back is everything outside the tail, and the tail is the longest rendering plus a margin: hex doubles a value's length and percent-encoding can triple it, so the window is two to three times the longest managed value. A stream trails by that many characters however slowly it produces them, and one that never produces that many shows nothing until it ends. **How far a stream lags is set by the longest value the host manages**, not by the flush interval:

| Longest managed value | A stream printing one 30-byte line a second         | One 300-byte line a second |
| --------------------- | --------------------------------------------------- | -------------------------- |
| ~46 B                 | starts after a few lines, then trails by about four | arrives as it is printed   |
| 4 KiB                 | minutes behind                                      | about half a minute behind |

This bound applies to `wrap.sh --stream`, the path a backgrounded command takes, and to the `redact` guarantee that a broker lost mid-stream truncates rather than empties: below the tail, nothing has been released yet. One long value sets this bound for every stream on the host. So a multi-line key, a PEM, or a `[[secret.link]]` read as `text` is worth keeping out of the managed set when the value can be held some other way.

**6. Minimum length gate.** A short password redacts unrelated output at random: if `cat` is a secret, "concatenate" is corrupted. [`[secret] min_length`](configuration.md#what-a-flag-sets) is the floor, and a value under it is **refused at load**: not held, not listed, not injectable.

The floor is a length, not an entropy. An ordinary word clears it and still redacts unrelated output: a ref holding `production` turns that word into a token wherever it appears, and a working command reads as broken. Such a value is also guessable by position, since the agent chooses the text a substitution lands in. That is [the oracle](design.md#what-this-gives-up) arriving through the redactor rather than around it. Usernames, hostnames and path components are rarely the secret: keep them out of the managed set.

There are two ceilings, neither a setting. A value at or over **16 KiB** is refused at load. The kernel's own limit is higher (Linux caps one environment variable at 128 KiB), so every value the broker holds is one it can inject.

The second counts what a value registers, because that is what it costs. Every rendering of every value enters one automaton, at about 21 bytes of the broker's memory per byte registered:

| Value                                                                            | Registers per byte of value | Memory per byte of value |
| -------------------------------------------------------------------------------- | --------------------------- | ------------------------ |
| a single-line token                                                              | about 13 bytes              | about 0.25 KB            |
| a multi-line key or PEM, which registers each line and a copy per line separator | about 160 bytes             | about 3.5 KB             |

A value registering more than **16 MiB** is refused at load. No value under 16 KiB is known to reach that: the shapes that register most stay under 4 MiB. A 16 KiB PEM costs about 35 MB.

16 KiB is above every credential this is for: an SSH private key, a TLS chain, a kubeconfig with its embedded CAs, any API token. A credential larger than that is a file rather than a value, and [`faramir block add --path`](operating.md#operator-commands) is the mechanism for it: refused to the agent's file tools, still readable by a brokered command. `faramir link` does not bypass the cap; a linked value enters the same automaton.

The other half of the same bound is on the broker's unit: `MemoryMax` holds it to a share of the machine, so a value **set** that has outgrown the host kills the broker rather than leaving the host's OOM killer to pick something else. `faramir doctor` reports what the broker holds against that limit, so a store growing towards it is seen before it is met.

Length is nearly the whole test. There is no distinct-character count and no entropy floor. Neither would be a strength check (`password` clears both), and the strength of a credential is the responsibility of whoever chose it. Length is a bound on what the redactor can search for without corrupting the output. A long low-entropy value such as `aaaaaaaa` matches any run of eight, but that corrupts the operator's own output rather than leaking a value. The one non-length refusal is a value shaped like faramir's own `«SECRET:…»` token, which the redactor emits and would re-wrap; no real credential is that shape.

Refusal closes the injection half only. A refused value is absent from the redactor, so if it reaches the output by another route it arrives in plaintext. That is why the list stays operator-side: the broker logs each refused ref at load, and `faramir broker --check` reports them under `secrets.not_redactable` and exits non-zero, while `faramir status` only counts them under `degraded`, and `faramir refs` leaves them out, counts them on stderr and exits `1`. Lengthen the secret rather than lowering the threshold.

**7. Stable tokens.** The same secret is always `«SECRET:home/router/admin»`, in every response and session. Two refs holding the same value share one token: the redactor deduplicates by value and keeps the first ref by name, so the name does not change between restarts. Guillemets are used because they almost never occur in tool output.

## What comes back is text, not bytes

Stage 1 is the reason. It applies on both paths: `faramir run` and a `faramir redact` stream normalise identically.

| Byte                                            | What arrives                                                |
| ----------------------------------------------- | ----------------------------------------------------------- |
| `\t`, `\n`, a bare `\r`                         | kept, CRLF normalised to `\n`                               |
| every other C0 control except `ESC`, and `\x7f` | dropped                                                     |
| an `ESC` beginning no recognised sequence       | kept, and rendered by termsafe before it reaches a terminal |
| a byte that is not valid UTF-8                  | `U+FFFD`, which is three bytes                              |
| an ANSI escape sequence                         | removed, the text around it kept                            |

So a command whose output is not text does not come back as written: random bytes expand, and an archive piped through will not open. That is the cost of stage 1, and stage 1 is what catches a value spliced with colour codes.

A caller cannot see this from the output itself, so `run` reports it the way it reports truncation: on stderr, even with `--quiet`, which suppresses the redaction summary and a successful run's `log_id`:

```text
faramir run: 1735 non-text byte(s) replaced; log_id=...
```

Only a replaced byte is counted, never a stripped escape. Colour is the ordinary case and says nothing about bytes being lost; an invalid byte is the signal that the output was binary. Redirect stdout to a file and the file is unchanged; the notice is on the other stream.

## The age key is not in the value set

No process the broker starts receives the key, can read it (`0400 faramir-keeper`), or can open the keeper's socket. So "no child prints the age key" holds by construction, not because the matcher catches it. Covering it here would be weaker than it looks: a child holding the key could write it to a file, and redaction only sees output.

## The audit log is redacted too

Output is recorded _after_ redaction, so the tokens the agent saw are what reaches disk. `argv` is redacted on the way in, because a caller can put a value there even though the broker never does. An unredacted log would be the only plaintext this system writes to disk: unbounded, and in `/var/log`, where backups and log shippers reach and the `0600` mode does not follow.

Cost: the log cannot say whether the value that arrived was current or stale. Compare the ref at the source. A value refused at load lands in the log in plaintext if it reaches output at all; `--check` names every such ref.

## Deliberately not done

- **No hashing or fuzzy matching.** The transformation space is unbounded; this is the documented boundary of the threat model.
- **No redaction of the request.** The agent chooses what it sends.
- **No reversal of a token.** Nothing maps `«SECRET:ref»` back to a value, including for the operator.
