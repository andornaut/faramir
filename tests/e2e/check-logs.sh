#!/bin/bash
# `faramir logs`, the operator's record.
#
# Every other suite tests what the broker does. This one tests the only thing
# that says what it did. Three claims rest on it and nothing else checks them:
#
#   - the log_id a refusal hands the agent resolves to a record an operator can
#     read, which is the whole point of citing an id the agent cannot read;
#   - the log holds no value, in any encoding, no matter what the command wrote;
#   - what the reader prints is what the log holds, on a log that has been
#     rotated, damaged, or written by something else.
#
# Run as root inside the e2e container.
set -u
SECRET='hunter2-correct-horse-battery'
TOKEN='«SECRET:db/password»'
LOG=/var/log/faramir/audit.log
PROJECT=/home/op/project
. "$(dirname "$0")/lib.sh" || { echo "e2e: lib.sh is missing beside $0" >&2; exit 2; }

run()  { runuser -u op -- /usr/local/bin/faramir run --quiet -t 30 -C "$PROJECT" "$@" 2>&1; }
# A listing row begins with the log_id: fourteen base36 characters for one this
# broker mints, ten hex for the tail of one an older broker wrote. Both are
# matched, the live log spanning an upgrade until it rotates.
logs() { /usr/local/bin/faramir logs --color never "$@" 2>&1; }

# configFor writes a config naming a log of this suite's own making, and prints
# its path. `faramir logs` reads the log the config names and takes no path of
# its own, so this is how a case is given a log to read: a synthetic one, a
# damaged one, or none at all.
configFor() {
  local log=$1 cfg=/tmp/logcfg-$2.toml
  sed 's#^log_path = .*#log_path = "'"$log"'"#' /etc/faramir/config.toml > "$cfg"
  printf '%s' "$cfg"
}
# logsAt is logs() against that config.
logsAt() {
  local cfg=$1; shift
  FARAMIR_CONFIG="$cfg" /usr/local/bin/faramir logs --color never "$@" 2>&1
}

# lastID is the id of the record written most recently.
lastID() { tail -1 "$LOG" | jq -r .log_id; }

echo "log $LOG, $(wc -l <"$LOG") records to start"

# --------------------------------------------------------------------------
head_ "1. who may read it"

out=$(runuser -u op -- head -c1 "$LOG" 2>&1)
grep -qi "permission denied" <<<"$out" && ok "the agent's uid cannot read the file" \
  || bad "op read the log directly: [$out]"

out=$(runuser -u op -- /usr/local/bin/faramir logs 2>&1); code=$?
if [ $code -eq 1 ] && grep -q "must run as root" <<<"$out"; then
  ok "faramir logs as the agent's uid: refused by name, exit 1"
else
  bad "as op: exit $code [$out]"
fi
grep -q "$SECRET" <<<"$out" && bad "the refusal carried a value" || ok "and it printed no record"

# The check is on the command, not on the file: a log the caller could read is
# still refused, so a copy left somewhere permissive does not become a way in.
cp "$LOG" /tmp/pub.log && chmod 0644 /tmp/pub.log
PUBCFG=$(configFor /tmp/pub.log pub); chmod 0644 "$PUBCFG"
out=$(runuser -u op -- env FARAMIR_CONFIG="$PUBCFG" /usr/local/bin/faramir logs 2>&1); code=$?
if [ $code -eq 1 ] && grep -q "must run as root" <<<"$out"; then
  ok "and refused even for a log that uid can read"
else
  bad "op read /tmp/pub.log: exit $code [$(head -c 120 <<<"$out")]"
fi
rm -f /tmp/pub.log "$PUBCFG"

mode=$(stat -c '%a %U:%G' "$LOG")
[ "$mode" = "600 faramir-broker:faramir-broker" ] && ok "the log is $mode" \
  || bad "the log is $mode, want 600 faramir-broker:faramir-broker"
dmode=$(stat -c '%a' /var/log/faramir)
[ "$dmode" = "750" ] && ok "its directory is 0750, so no account can stat the log" \
  || bad "the log directory is $dmode, want 750"

logs -n 1 >/dev/null 2>&1 && ok "root reads it" || bad "root could not read the log"

# --------------------------------------------------------------------------
head_ "2. the log_id a refusal hands out resolves"
#
# `faramir run` prints "log_id=..." on a refusal, so the model is handed an id
# the operator can look up. An id naming no record sends somebody to look up
# nothing.

cited() { # description, then the argv of a run that must be refused
  local label=$1; shift
  local out id
  out=$(run "$@")
  id=$(sed -n 's/.*log_id=\([^ ]*\).*/\1/p' <<<"$out" | head -1)
  if [ -z "$id" ]; then
    bad "$label: the refusal cited no log_id: [$(head -c 100 <<<"$out")]"
    return
  fi
  if logs "$id" >/dev/null 2>&1; then
    ok "$label -> $id resolves"
  else
    bad "$label: log_id $id names no record"
    return
  fi
}

cited "unknown ref"      --env X=faramir://no/such -- /bin/true
cited "no such program"  -- /bin/nosuchprogram
cited "cwd is a file"    -C /etc/hostname -- /bin/true
cited "cwd is absent"    -C /nonexistent-dir-xyz -- /bin/true

# A record found by id must be the record asked for, not merely a record.
out=$(run --env X=faramir://no/such -- /bin/true)
id=$(sed -n 's/.*log_id=\([^ ]*\).*/\1/p' <<<"$out" | head -1)
detail=$(logs "$id")
grep -q "$id" <<<"$detail" && ok "the detail view names the id asked for" \
  || bad "lookup returned another record: [$detail]"
grep -q "unknown secret ref: no/such" <<<"$detail" && ok "and carries why it was refused" \
  || bad "the record does not say why: [$detail]"
grep -q "op (uid $(id -u op))" <<<"$detail" && ok "and who asked" \
  || bad "the record does not name the caller: [$detail]"

# --------------------------------------------------------------------------
head_ "3. the columns say how each record ended"

run -- /bin/true >/dev/null;                     idOK=$(lastID)
run -- /bin/sh -c 'exit 7' >/dev/null;           idFail=$(lastID)
run -t 1 -- /bin/sleep 5 >/dev/null;             idSlow=$(lastID)
run --env PW=faramir://db/password -- \
    /bin/sh -c 'echo a $PW; echo b $PW' >/dev/null; idRedact=$(lastID)
printf 'hello world\n' | runuser -u op -- /usr/local/bin/faramir redact >/dev/null 2>&1
idRedactOp=$(lastID)

row() { logs -n 40 | grep -F "$1"; }

grep -qE 'exit 0 +[0-9.]+s' <<<"$(row "$idOK")"   && ok "a run that succeeded shows its exit and duration" \
  || bad "exit 0 row: [$(row "$idOK")]"
# What the caller is told on stderr the log has to say too, or a reader is shown
# an excerpt of a lossy rendering as though it were the output.
run -- /bin/sh -c 'head -c 2000000 /dev/zero | tr "\0" a' >/dev/null; idCut=$(lastID)
grep -q 'truncated' <<<"$(row "$idCut")" && ok "a truncated run is marked in the listing" \
  || bad "nothing marks a truncated row: [$(row "$idCut")]"
/usr/local/bin/faramir logs "$idCut" --color never 2>/dev/null | grep -q 'output cut' \
  && ok "  and the detail view says how much was dropped" \
  || bad "the detail view does not say the output was cut"
run -- /bin/sh -c 'head -c 50000 /dev/urandom' >/dev/null; idBin=$(lastID)
grep -q 'non-text' <<<"$(row "$idBin")" && ok "output that was not text is marked in the listing" \
  || bad "nothing marks a binary row: [$(row "$idBin")]"
/usr/local/bin/faramir logs "$idBin" --color never 2>/dev/null | grep -q 'non-text' \
  && ok "  and the detail view says how many bytes were replaced" \
  || bad "the detail view does not say the output was not text"
grep -q 'exit 7' <<<"$(row "$idFail")"            && ok "a non-zero exit shows the code" \
  || bad "exit 7 row: [$(row "$idFail")]"
grep -q 'timed out' <<<"$(row "$idSlow")"         && ok "a timeout says so rather than showing its kill signal" \
  || bad "timeout row: [$(row "$idSlow")]"
grep -q '2 redacted' <<<"$(row "$idRedact")"      && ok "the redaction count is the credential's arrival" \
  || bad "redaction row: [$(row "$idRedact")]"
grep -q 'B in' <<<"$(row "$idRedactOp")"          && ok "a redact op shows the size of what it was given" \
  || bad "redact row: [$(row "$idRedactOp")]"

# The refusals from L2 ran but never started a command. What the operator sees
# for them in the listing is the question here.
idRef=$(jq -r 'select(.refused != null) | .log_id' "$LOG" | tail -1)
if [ -n "$idRef" ]; then
  code=$(jq -r --arg i "$idRef" 'select(.log_id==$i) | .refused' "$LOG")
  rowRef=$(row "$idRef")
  # The code itself, not the word "refused": it is the string the caller was
  # answered with, so the listing can be matched against what the agent reported
  # and scanned for one kind of refusal.
  if grep -qF "$code" <<<"$rowRef"; then
    ok "a refused record names its code in the listing ($code)"
  else
    bad "the listing does not say a record was refused (refused=$code): [$rowRef]"
  fi
  if grep -qF "$code" <<<"$(logs "$idRef")"; then
    ok "and the detail view names it too"
  else
    bad "the detail view does not name refused=$code: [$(logs "$idRef")]"
  fi
  # A refusal is a failure, and the column is painted so an operator scanning
  # for one finds it.
  if /usr/local/bin/faramir logs --color always -n 40 | grep -F "$code" | grep -qP '\x1b\[31m'; then
    ok "and it is painted as a failure, like a non-zero exit"
  else
    bad "the refusal row is not painted as a failure"
  fi
else
  bad "no refused record was written at all"
fi

# The other shape of "this never became a finished command": an error and no
# exit code, which the broker writes when the program will not resolve. It
# carries no refusal code, so the row has to say something of its own.
idNoProg=$(jq -r 'select(.refused == null and .error != null and .exit_code == null) | .log_id' "$LOG" | tail -1)
if [ -n "$idNoProg" ]; then
  grep -q 'failed' <<<"$(row "$idNoProg")" \
    && ok "a request that failed without being refused reads as failed" \
    || bad "a failure with no exit code renders blank: [$(row "$idNoProg")]"
  grep -q 'no such program' <<<"$(logs "$idNoProg")" \
    && ok "and the detail view says what failed" \
    || bad "the detail view does not say what failed"
else
  bad "no failed-without-refusal record was written"
fi

# The point of both: no row that did not run is left looking like one that ran.
blank=$(logs -n 40 | grep -E '^[0-9a-z]{14} ' | awk '{ if ($3 == "run" && $4 ~ /^\//) print }' | wc -l)
[ "$blank" -eq 0 ] && ok "no exec row is left with an empty outcome column" \
  || bad "$blank exec rows render as neither run nor refused"

# One day header, not one per row.
days=$(logs -n 40 | grep -cE '^[0-9]{4}-[0-9]{2}-[0-9]{2} ')
[ "$days" -eq 1 ] && ok "the date is a header, printed once" || bad "$days date headers in one day's listing"

# Oldest first: the log is read against what somebody remembers doing.
last=$(logs -n 3 | grep -v '^[0-9]\{4\}-' | tail -1 | awk '{print $1}')
[ "$last" = "$(lastID)" ] && ok "the newest record is last" \
  || bad "the last row is $last, newest is $(lastID)"

# --------------------------------------------------------------------------
head_ "4. -n asks for a count, and gets exactly that"

total=$(wc -l <"$LOG")
rows() { logs -n "$1" | grep -cE '^[0-9a-z]{14} '; }

# Which records a count selects is TestTailRecordsCounts in internal/auditview.
# What a real log shows is the flag reaching it.
[ "$(rows 5)" -eq 5 ] && ok "-n 5 prints five" || bad "-n 5 printed $(rows 5)"
[ "$(rows $((total + 10)))" -eq "$total" ] && ok "-n past the end prints the $total there are" \
  || bad "-n $((total+10)) printed $(rows $((total+10)))"

out=$(logs -n 0); code=$?
[ $code -eq 0 ] && [ "$(grep -cE '^[0-9a-z]{14} ' <<<"$out")" -eq 0 ] \
  && ok "-n 0 asks for nothing and gets nothing, exit 0" || bad "-n 0: exit $code [$out]"
# Asking for none and having none are different answers. The log here is full
# of records, so saying it "holds no records" would be a claim about the host.
grep -q 'asks for no records' <<<"$out" && ok "-n 0 says the count is why, not the log" \
  || bad "-n 0 on a log of $total records: [$out]"

# --------------------------------------------------------------------------
head_ "5. a log that was damaged, or written by something else"

DMG=/tmp/damaged.log
{
  echo '{"log_id":"w5vqcccc000001","at":1786000001,"op":"run","cmd":["/bin/one"],"exit_code":0}'
  echo 'this is not json at all'
  echo '{"log_id":"half-written","op":"exe'
  echo '[1,2,3]'
  echo '"just a string"'
  echo 'null'
  echo ''
  echo '   '
  echo '{"log_id":"w5vqcccc000002","at":1786000002,"op":"run","cmd":["/bin/two"],"exit_code":0}'
  printf '{"log_id":"no-newline-yet","op":"run"'
} > "$DMG"

DMGCFG=$(configFor "$DMG" dmg)
out=$(logsAt "$DMGCFG"); code=$?
[ $code -eq 0 ] && ok "a damaged log still lists, exit 0" || bad "exit $code on a damaged log"
grep -q '/bin/one' <<<"$out" && grep -q '/bin/two' <<<"$out" \
  && ok "the records either side of the damage are shown" || bad "a good record was lost: [$out]"

# Five lines end in a newline and do not parse. The count is the whole promise:
# a listing that looks complete when a record is missing answers wrongly.
n=$(sed -n 's/.*: \([0-9]*\) line(s) do not parse.*/\1/p' <<<"$out")
[ "$n" = 5 ] && ok "all 5 unparseable lines are counted" \
  || bad "reported $n unparseable lines, want 5 (a JSON 'null' line parses to no record)"

# The warning is the operator's, and must not be mistaken for a record. The
# binary directly, not logs(): that helper merges the two streams, which is the
# thing under test here.
warn=$(FARAMIR_CONFIG="$DMGCFG" /usr/local/bin/faramir logs --color never 2>&1 >/dev/null)
grep -q 'do not parse' <<<"$warn" && ok "the warning goes to stderr, clear of the listing" \
  || bad "nothing on stderr: [$warn]"
body=$(FARAMIR_CONFIG="$DMGCFG" /usr/local/bin/faramir logs --color never 2>/dev/null)
grep -q 'do not parse' <<<"$body" && bad "the warning is mixed into the listing" \
  || ok "and stdout is records only, so a pipe into a parser stays clean"

out=$(logsAt "$DMGCFG" w5vqcccc000002); code=$?
[ $code -eq 0 ] && grep -q '/bin/two' <<<"$out" \
  && ok "and a lookup past the damage still finds its record" || bad "lookup: exit $code [$out]"

# --------------------------------------------------------------------------
head_ "6. rotation: the file moves and the broker does not notice"

before=$(wc -l <"$LOG")
oldID=$(head -1 "$LOG" | jq -r .log_id)
logrotate -f /etc/logrotate.d/faramir; code=$?
[ $code -eq 0 ] && ok "logrotate runs the installed rule" || bad "logrotate exit $code"

[ -f "$LOG.1.gz" ] && ok "the old log is $LOG.1.gz, the name the hint gives" \
  || bad "no $LOG.1.gz after rotation"
mode=$(stat -c '%a %U:%G' "$LOG")
[ "$mode" = "600 faramir-broker:faramir-broker" ] && ok "the new log is $mode, not the daemon's umask" \
  || bad "after rotation the log is $mode"
mode=$(stat -c '%a %U:%G' "$LOG.1.gz")
[ "$mode" = "600 faramir-broker:faramir-broker" ] && ok "and the rotated one keeps $mode" \
  || bad "the rotated log is $mode"

# No copytruncate and no signal: the next append reopens by path. Two lines,
# an exec being a pair: one record when the child starts and one when it ends.
run -- /bin/echo after-rotation >/dev/null
newID=$(lastID)
[ "$(wc -l <"$LOG")" -eq 2 ] && ok "the broker wrote to the new file with no reload" \
  || bad "the live log holds $(wc -l <"$LOG") lines after one command, want the pair"
logs "$newID" >/dev/null 2>&1 && ok "and that record reads back" || bad "the post-rotation record does not read back"

out=$(logs "$oldID"); code=$?
[ $code -eq 1 ] && ok "an id that rotated out is a failure, not an empty answer" || bad "rotated-out id: exit $code"
grep -q 'rotated files not searched' <<<"$out" && ok "and says rotated files were not searched" \
  || bad "the refusal does not say rotated files were skipped: [$out]"
gz=$(zcat "$LOG.1.gz" | wc -l)
[ "$gz" -eq "$before" ] && ok "the rotated file holds all $before records, still JSONL" \
  || bad "the rotated file holds $gz of $before records"
zcat "$LOG.1.gz" | jq -e . >/dev/null 2>&1 && ok "and every line of it parses" \
  || bad "the rotated file does not parse as JSONL"
zcat "$LOG.1.gz" | grep -qF "$SECRET" && bad "the rotated log carries a value" \
  || ok "and carries no value"

# --------------------------------------------------------------------------
head_ "7. no value reaches the log, whatever the command does with it"

run --env PW=faramir://db/password -- /bin/sh -c '
  echo plain $PW
  echo b64 $(printf %s "$PW" | base64)
  echo hex $(printf %s "$PW" | xxd -p)
  echo url $(printf %s "$PW" | jq -sRr @uri)
  echo json $(printf %s "$PW" | jq -Rs .)
  echo split-across-a-write $PW
  echo "$PW" >&2
  exit 4' >/dev/null
idEnc=$(lastID)

grep -qF "$SECRET" "$LOG" && bad "the plaintext value is in the log" || ok "the log holds no plaintext value"
for enc in "$(printf %s "$SECRET" | base64)" "$(printf %s "$SECRET" | xxd -p)"; do
  grep -qF "$enc" "$LOG" && bad "an encoded value is in the log" || ok "nor an encoding of it (${enc:0:12}...)"
done
out=$(logs "$idEnc")
grep -qF "$SECRET" <<<"$out" && bad "faramir logs printed a value" || ok "faramir logs prints none either"
grep -qF "$TOKEN" <<<"$out" && ok "what it prints in its place is the token" || bad "no token in the record: [$out]"
grep -q 'exit 4' <<<"$out" && ok "and the command's own exit is intact" || bad "exit code lost: [$out]"

# The refusal path echoes the caller's cwd back, so a value standing in a path
# is how one reaches that text at all.
d=$(runuser -u op -- mktemp -d)
runuser -u op -- mkdir -p "$d/$SECRET"
out=$(run -C "$d/$SECRET/missing" -- /bin/true)
grep -qF "$SECRET" <<<"$out" && bad "the refusal echoed the value back" || ok "a value inside a cwd is redacted in the refusal"
grep -qF "$SECRET" "$LOG" && bad "and it reached the log" || ok "and does not reach the log"
rm -rf "$d"

# --------------------------------------------------------------------------
head_ "8. the log is the agent's text, printed on the operator's terminal"

# argv is chosen by the agent. A row it can forge is a row that lies.
run -- /bin/echo "$(printf 'x\n9999999999  00:00:00  exec   FORGED')" >/dev/null
listing=$(logs -n 5)
grep -qE '^9999999999' <<<"$listing" && bad "argv forged a listing row" || ok "a newline in argv cannot forge a row"
grep -q 'FORGED' <<<"$listing" && ok "it is shown, escaped, on the row it belongs to" \
  || bad "the argv was dropped rather than escaped: [$listing]"

run -- /bin/sh -c 'printf "real\rFAKE\n"; printf "\033[2J\033[H"; printf "esc\033]0;title\a\n"' >/dev/null
idCtl=$(lastID)
out=$(logs "$idCtl")
printf '%s' "$out" | grep -qP '\r' && bad "a bare CR reached the terminal" || ok "a CR in output is escaped, not obeyed"
printf '%s' "$out" | grep -qP '\x1b' && bad "an ESC reached the terminal" || ok "and an ESC cannot rewrite the screen"
grep -q 'real' <<<"$out" && ok "while the text itself is still readable" || bad "the output was dropped: [$out]"

# Every printed line of a record's output stays inside the record's block.
starts=$(logs "$idCtl" | grep -cE '^[0-9a-z]{14} ')
[ "$starts" -eq 1 ] && ok "one record prints one header line" || bad "$starts header lines for one record"

# --------------------------------------------------------------------------
head_ "9. many at once, one line each"

n=24
for i in $(seq "$n"); do
  runuser -u op -- /usr/local/bin/faramir run --quiet -t 30 -C "$PROJECT" \
    --env PW=faramir://db/password -- /bin/sh -c "echo c$i \$PW" >/dev/null 2>&1 &
done
wait
sleep 1

log_line_count=$(wc -l <"$LOG")
recs=$(jq -c . "$LOG" 2>/dev/null | wc -l)
[ "$log_line_count" -eq "$recs" ] && ok "every line of the log is one whole record ($recs)" \
  || bad "$log_line_count lines, $recs parse: a write interleaved"
# Distinct per command rather than per record: an exec writes a pair sharing
# one, so the id is counted once each half has been reduced to its command.
ids=$(jq -r 'select(.op=="run" or .op=="run_started") | "\(.log_id) \(.op)"' "$LOG" | sort | wc -l)
uniq=$(jq -r 'select(.op=="run" or .op=="run_started") | "\(.log_id) \(.op)"' "$LOG" | sort -u | wc -l)
[ "$ids" -eq "$uniq" ] && ok "and every log_id is distinct per record ($uniq)" \
  || bad "$((ids-uniq)) log_ids repeat within one half of the pair"
got=$(jq -r 'select(.op=="run") | .cmd[-1]' "$LOG" | grep -c '^echo c[0-9]* \$PW$')
[ "$got" -eq "$n" ] && ok "all $n concurrent runs are recorded" || bad "$got of $n recorded"
# One start record per command that ran, and none for one refused before it did:
# over [command] concurrency the broker refuses rather than queues, and a
# command that never started has nothing to say it began.
starts=$(jq -r 'select(.op=="run_started") | .cmd[-1]' "$LOG" | grep -c '^echo c[0-9]* \$PW$')
ran=$(jq -r 'select(.op=="run" and .exit_code != null) | .cmd[-1]' "$LOG" | grep -c '^echo c[0-9]* \$PW$')
[ "$starts" -eq "$ran" ] && ok "and each of the $ran that ran was in the log from the moment it started" \
  || bad "$starts start records for $ran commands that ran"
grep -qF "$SECRET" "$LOG" && bad "concurrency put a value in the log" || ok "and none of them wrote a value"
skipped=$(logs -n 40 2>&1 >/dev/null | grep -c 'do not parse')
[ "$skipped" -eq 0 ] && ok "the reader finds nothing unparseable" || bad "the reader reported damage"

# --------------------------------------------------------------------------
head_ "10. one record is bounded, however much the command wrote"

# A constant now rather than a key: internal/config MaxRecordBytes.
maxbytes=262144
run -- /bin/sh -c 'tr -dc a-z </dev/urandom | head -c 3000000; echo' >/dev/null
idBig=$(lastID)
bytes=$(tail -1 "$LOG" | wc -c)
[ "$bytes" -le "$maxbytes" ] && ok "3 MiB of output made a ${bytes}-byte line (cap $maxbytes)" \
  || bad "the line is $bytes bytes, over the $maxbytes cap"
[ "$(tail -1 "$LOG" | jq -r .output_truncated)" = true ] && ok "and the record says it was truncated" \
  || bad "the record does not admit the truncation"
logs "$idBig" | tail -1 | grep -q 'truncated at' && ok "the reader prints the marker where the text stops" \
  || bad "no truncation marker in the detail view"
[ "$(logs -n 1 | grep -cE '^[0-9a-z]{14} ')" -eq 1 ] && ok "and the listing still renders it as one row" \
  || bad "the big record broke the listing"

# The case the cap is counted in encoded bytes for: '<' costs six as JSON, so a
# cap counted before encoding would be six times the size the operator set.
# '<' rather than a C0 control, which redaction strips on the way in and so
# never reaches the encoder at all.
run -- /bin/sh -c 'head -c 400000 /dev/zero | tr "\0" "<"' >/dev/null
bytes=$(tail -1 "$LOG" | wc -c)
kept=$(tail -1 "$LOG" | jq -r '.output | length')
if [ "$bytes" -le "$maxbytes" ]; then
  ok "400k of '<' fits the cap ($bytes bytes on the line)"
else
  bad "'<' blew the cap: $bytes bytes for a $maxbytes cap"
fi
# Six bytes apiece means well under a sixth of the cap survives as text.
if [ "$kept" -lt $((maxbytes / 5)) ]; then
  ok "and only $kept chars were kept, the cap being counted in encoded bytes"
else
  bad "$kept chars kept under a $maxbytes cap: the cap was counted before encoding"
fi

# --------------------------------------------------------------------------
head_ "11. where it reads from"

NOPECFG=$(configFor /var/log/faramir/nope.log nope)
out=$(logsAt "$NOPECFG"); code=$?
[ $code -eq 1 ] && grep -q 'nothing brokered yet' <<<"$out" \
  && ok "an absent log says what that means, not 'no such file'" || bad "absent log: exit $code [$out]"

: > /tmp/empty.log
out=$(logsAt "$(configFor /tmp/empty.log empty)"); code=$?
[ $code -eq 0 ] && grep -q 'holds no records' <<<"$out" \
  && ok "an empty log is not an error" || bad "empty log: exit $code [$out]"

# An absent log outranks the count: -n 0 on a host where nothing has been
# brokered must say that, not answer a question about the count.
out=$(logsAt "$NOPECFG" -n 0); code=$?
[ $code -eq 1 ] && grep -q 'nothing brokered yet' <<<"$out" \
  && ok "an absent log is named even when -n asked for nothing" \
  || bad "-n 0 on an absent log: exit $code [$out]"

out=$(logsAt "$(configFor /var/log/faramir dir)"); code=$?
[ $code -eq 1 ] && ok "a directory named as the log fails rather than printing junk" \
  || bad "a directory as log_path: exit $code [$(head -c 100 <<<"$out")]"

# The config is the only thing that says which log is read.
echo '{"log_id":"w5vqbbbb000001","at":1786000001,"op":"run","cmd":["/bin/other-log"],"exit_code":0}' > /tmp/other.log
out=$(logsAt "$(configFor /tmp/other.log other)" -n 1)
grep -q '/bin/other-log' <<<"$out" && ok "FARAMIR_CONFIG sends it to that config's log" \
  || bad "FARAMIR_CONFIG: [$out]"

out=$(FARAMIR_CONFIG=/tmp/nosuch.toml logs); code=$?
[ $code -eq 1 ] && grep -q 'config' <<<"$out" && ok "a config that is not there is named as such" \
  || bad "missing config: exit $code [$out]"

# --color always is what a pipe into less needs; auto into a pipe must not.
raw=$(/usr/local/bin/faramir logs --color always -n 1 | cat)
printf '%s' "$raw" | grep -qP '\x1b\[' && ok "--color always paints into a pipe" || bad "--color always painted nothing"
raw=$(/usr/local/bin/faramir logs -n 1 | cat)
printf '%s' "$raw" | grep -qP '\x1b\[' && bad "auto painted a pipe" || ok "auto leaves a pipe unpainted"

# --------------------------------------------------------------------------
head_ "12. record shapes the broker writes but this run did not produce"
#
# Synthetic records, so what is under test is the rendering only. The rows and
# fields internal/auditview's own tests render are not repeated here.

SYN=/tmp/shapes.log
cat > "$SYN" <<'BODY'
{"log_id":"w5vqdddd000001","at":1786000101,"op":"escalate","approved":true,"peer":{"uid":1001,"pid":10},"cmd":["/usr/bin/apt","install","-y","curl"],"run_log_id":"w5vqdddd000002","outcome":"approved at the console"}
{"log_id":"w5vqdddd000004","at":1786000104,"op":"edit","file":"/etc/faramir/secrets/app.sops.yml","peer":{"uid":0,"pid":12}}
{"log_id":"w5vqdddd000006","at":1786000106,"op":"run","cmd":["/bin/sh"],"exit_code":0,"redactions":[{"token":"«SECRET:db/password»","count":3},{"token":"«SECRET:api/token»","count":1}]}
BODY

SYNCFG=$(configFor "$SYN" syn)
out=$(logsAt "$SYNCFG")
grep -q 'app.sops.yml' <<<"$out" && ok "an edit names the file it changed" || bad "edit row: [$out]"
grep -q '4 redacted' <<<"$out" && ok "the listing sums the per-token counts" || bad "sum row: [$out]"

out=$(logsAt "$SYNCFG" w5vqdddd000001)
grep -q 'w5vqdddd000002' <<<"$out" && ok "an escalation points at the command it authorised" || bad "no run_log_id: [$out]"
grep -q 'approved at the console' <<<"$out" && ok "and says how it was answered" || bad "no outcome: [$out]"

# --------------------------------------------------------------------------
head_ "13. --watch: the log as it is written"
#
# On a log of this suite's own making rather than the live one, so what is under
# test is the reader and not what the broker happened to do while it ran.

WATCH=/tmp/watch.log
OUT=/tmp/watch.out
WATCHCFG=$(configFor "$WATCH" watch)
synth() { printf '{"log_id":"w5vqeeee%06d","at":%d,"op":"run","cmd":["/bin/echo","%s"],"exit_code":0}\n' "$2" "$((1786000200 + $2))" "$1"; }

# A host where nothing has been brokered has no log at all: the broker makes it
# by writing the first record, so a watcher started before that waits for it
# rather than exiting on a file that is about to exist.
rm -f "$WATCH"
FARAMIR_CONFIG="$WATCHCFG" /usr/local/bin/faramir logs --color never --watch -n 1 >"$OUT" 2>&1 &
watcher=$!
printed() { grep -q "$1" "$OUT"; }
waitfor 10 printed 'no audit log at' && ok "a watcher on a host with no log yet says so rather than watching in silence" \
  || bad "nothing said about the absent log: [$(cat "$OUT")]"
kill -0 "$watcher" 2>/dev/null && ok "and keeps waiting" \
  || bad "the watcher exited before the log existed: [$(cat "$OUT")]"
synth first-ever 0 > "$WATCH"
waitfor 10 printed first-ever && ok "and picks the log up when the first record creates it" \
  || bad "the first record did not arrive: [$(cat "$OUT")]"
kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null

synth backlog 1 > "$WATCH"
FARAMIR_CONFIG="$WATCHCFG" /usr/local/bin/faramir logs --color never --watch -n 1 >"$OUT" 2>&1 &
watcher=$!
waitfor 10 printed backlog && ok "the records already in the log are printed first" \
  || bad "no backlog: [$(cat "$OUT")]"
synth arrived 2 >> "$WATCH"
waitfor 10 printed arrived && ok "and a record appended after that arrives on its own" \
  || bad "an appended record did not arrive: [$(cat "$OUT")]"

# Half a record is half a line: held until its newline, and not reported as
# damage in the meantime.
printf '{"log_id":"w5vqeeee000003","at":1786000203,"op":"run","cmd":["/bin/echo","half' >> "$WATCH"
sleep 2
grep -q half "$OUT" && bad "a record still being written was printed: [$(cat "$OUT")]" \
  || ok "a line still being appended is held rather than shown"
grep -q 'do not parse' "$OUT" && bad "and it was reported as damage: [$(cat "$OUT")]" \
  || ok "and is not counted as a record lost"
printf 'finished"],"exit_code":0}\n' >> "$WATCH"
waitfor 10 printed halffinished && ok "it prints whole once its line ends" \
  || bad "the finished record did not print: [$(cat "$OUT")]"

# Rotation, the way logrotate does it here: rename, then the next write creates
# the file again. A watcher left running has to follow the path.
mv "$WATCH" "$WATCH.1"
sleep 2
kill -0 "$watcher" 2>/dev/null && ok "the gap where the path has no file is waited out" \
  || bad "the watcher stopped when the log was renamed: [$(cat "$OUT")]"
synth after-rotation 4 > "$WATCH"
waitfor 10 printed after-rotation && ok "and the new file is picked up with no restart" \
  || bad "nothing after rotation: [$(cat "$OUT")]"

kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
rows=$(grep -cE '^[0-9a-z]{14} ' "$OUT")
[ "$rows" -eq 4 ] && ok "four records written, four rows printed, none twice" \
  || bad "$rows rows for four records: [$(cat "$OUT")]"
[ "$(grep -cE '^[0-9]{4}-[0-9]{2}-[0-9]{2} ' "$OUT")" -eq 1 ] \
  && ok "with one date header across the whole run" \
  || bad "the date header repeated: [$(cat "$OUT")]"

# --json cannot close an array it has no last record for, so it streams values.
synth streamed 5 >> "$WATCH"
FARAMIR_CONFIG="$WATCHCFG" /usr/local/bin/faramir logs --watch --json -n 1 >"$OUT" 2>/dev/null &
watcher=$!
waitfor 10 printed streamed
synth also-streamed 6 >> "$WATCH"
waitfor 10 printed also-streamed
kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
[ "$(jq -s length "$OUT")" -eq 2 ] && ok "--json --watch prints one value per record" \
  || bad "--json --watch: [$(cat "$OUT")]"
rm -f "$WATCH" "$WATCH.1" "$OUT"

# --------------------------------------------------------------------------
head_ "14. a command is in the log while it is still running"
#
# An exec is two records under one log_id: one when the child starts, one when
# it ends. Without the first a command is absent from the log for as long as it
# takes, so a playbook shows up only once it is over and a run that never
# returns leaves nothing behind at all.
#
# On the live log, because what is under test is what the broker writes.

runuser -u op -- /usr/local/bin/faramir run --quiet -t 30 -C "$PROJECT" -- /bin/sleep 8 >/dev/null 2>&1 &
slow=$!
sleep 3
ID=$(jq -r 'select(.op=="run_started" and (.cmd|join(" ")|test("sleep 8"))) | .log_id' $LOG 2>/dev/null | tail -1)
[ -n "$ID" ] && [ "$ID" != null ] && ok "a running command is already in the log ($ID)" \
  || bad "nothing was recorded until the command finished"
[ "$(jq -r --arg id "$ID" 'select(.log_id==$id and .op=="run") | .exit_code' $LOG 2>/dev/null | tail -1)" = "" ] \
  && ok "and has no ending yet, there being none" || bad "an ending was recorded before the command ended"
# The listing says started rather than leaving the column blank, which would
# read as a command that ran and did nothing.
logs -n 40 | grep -F "$ID" | grep -q started && ok "the listing reads it as started" \
  || bad "a started command renders with no outcome: $(logs -n 40 | grep -F "$ID")"
# And a lookup answers with what is known of it so far.
logs "$ID" | grep -q 'sleep 8' && ok "and faramir logs <id> resolves it while it runs" \
  || bad "a running command's id does not resolve: $(logs "$ID" | head -2)"

wait $slow 2>/dev/null
ended=$(jq -r --arg id "$ID" 'select(.log_id==$id and .op=="run") | .exit_code' $LOG 2>/dev/null | tail -1)
[ "$ended" = 0 ] && ok "the second record lands when it ends: exit 0" \
  || bad "no ending was recorded for $ID: [$ended]"
# The pair shares one id, and a lookup now answers with the half that says how
# it went rather than the half that says it began.
logs "$ID" | grep -qE 'exit +0|exit_code' && ok "and the id now resolves to the ending" \
  || bad "the lookup still answers with the start: $(logs "$ID" | head -3)"
# A reader selecting exec still sees one record per command.
[ "$(jq -r --arg id "$ID" 'select(.log_id==$id and .op=="run") | .log_id' $LOG 2>/dev/null | wc -l)" -eq 1 ] \
  && ok "and op==run is still one record per command" || bad "op==run matched the pair"

# --------------------------------------------------------------------------
summary
