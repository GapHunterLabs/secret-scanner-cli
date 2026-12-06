#!/usr/bin/env bash
# End-to-end check of the pre-commit hook: a real repository, real `git commit`s,
# and the hook run by Git itself.
#
# Usage: hook-e2e.sh <command that runs the tool, one string> <empty work dir>
#   hook-e2e.sh "$PWD/dist/secret-scanner-cli-linux-x64" /tmp/hook-e2e
#   hook-e2e.sh "java -jar $PWD/build/libs/secret-scanner-cli-0.4.3.jar" /tmp/hook-e2e
set -u
TOOL=$1
WORK=$2
PY=$(command -v python3 || command -v python) || { echo "hook-e2e: python is not on PATH" >&2; exit 2; }
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK" || exit 2

G() { git -c user.name=e2e -c user.email=e2e@example.invalid -c commit.gpgsign=false "$@"; }
passed=0; failed=0
ok() { echo "hook-e2e: ok: $*"; passed=$((passed + 1)); }
bad() { echo "hook-e2e: FAIL: $*"; failed=$((failed + 1)); }
utf8() { "$PY" -I -c "import sys; open(sys.argv[1], 'rb').read().decode('utf-8')" "$1" 2>/dev/null; }

# Fake credentials, assembled from pieces so no complete token is committed.
AWS="AKIA""Q7LM2XV9RT4KP8WZ"
GH="ghp_$(printf 'a%.0s' $(seq 36))"

git init -q . && git config core.autocrlf false

$TOOL --install-hook > install.out 2>&1; c=$?
[ "$c" -eq 0 ] && ok "install exits 0" || { bad "install exited $c"; cat install.out; }
head -2 .git/hooks/pre-commit | grep -q "secret-scanner-cli pre-commit hook" && ok "the hook carries the marker" || bad "no marker"
grep -q -- "--expect-sha256" .git/hooks/pre-commit && ok "the hook pins the tool's SHA-256" || bad "no SHA-256 pin"

# 1. A staged key stops the commit and is never printed in full.
printf 'name=demo\n' > app.properties && G add app.properties
G commit -q -m clean > c0.out 2>&1 && ok "a clean first commit goes through" || { bad "a clean first commit was refused"; cat c0.out; }
printf 'AWS_ACCESS_KEY_ID=%s\n' "$AWS" > .env && G add .env
G commit -q -m "add key" > c1.out 2>&1 && bad "a commit with a key went through" || ok "a commit with a key is refused"
grep -q "this commit was stopped" c1.out && ok "the message says the commit was stopped" || { bad "no 'stopped' message"; cat c1.out; }
grep -q "$AWS" c1.out && bad "the key was printed in full" || ok "the key is never printed in full"
[ "$(git rev-list --count HEAD)" = 1 ] && ok "no commit was made" || bad "a commit was made"
# The --explain hint names a command that runs this same tool: run it as printed.
hint=$(sed -n 's/.*(https[^)]*)\. \(.*\) --explain AWS_ACCESS_KEY lists every step\.$/\1/p' c1.out | head -n1)
if [ "$hint" != "secret-scanner-cli" ] && case "$hint" in *secret-scanner-cli*) true ;; *) false ;; esac; then
  ok "the --explain hint names this tool ($hint)"
  if eval "$hint --explain AWS_ACCESS_KEY" > explain.out 2>&1 && head -n1 explain.out | grep -q "^AWS_ACCESS_KEY (high)"; then
    ok "and that command runs --explain"
  else
    bad "the hinted command does not run"; cat explain.out
  fi
else
  bad "no runnable --explain hint (got '$hint')"; grep -- "--explain" c1.out
fi
G reset -q .env && rm .env

# 2. `git commit -a` builds a temporary index (GIT_INDEX_FILE); the hook must scan that one.
printf 'token=%s\n' "$GH" > app.properties
G commit -q -a -m "commit -a" > c2.out 2>&1 && bad "commit -a with a token went through" || ok "commit -a with a token is refused"
grep -q "app.properties:1:" c2.out && ok "it scanned the change staged only by commit -a" || { bad "commit -a change missed"; cat c2.out; }
G checkout -q -- app.properties

# 3. Clean, and medium-only, commits go through.
printf 'name=demo2\n' > app.properties
G commit -q -a -m clean2 > c3.out 2>&1 && ok "a clean commit goes through" || { bad "a clean commit was refused"; cat c3.out; }
printf 'db.password=Xk9mQ2pL8vRnZ4wT7Ba3\n' > db.properties && G add db.properties
G commit -q -m medium > c4.out 2>&1 && ok "a commit with only a name + entropy guess goes through" || { bad "a medium-only commit was refused"; cat c4.out; }
grep -q "the commit can go ahead" c4.out && ok "and the guess is reported" || { bad "no go-ahead message"; cat c4.out; }

# 4. Spanish, as UTF-8 whatever the platform's own encoding.
$TOOL --install-hook --lang es > /dev/null 2>&1
grep -q "'--lang' 'es'" .git/hooks/pre-commit && ok "reinstalled with --lang es" || bad "--lang es not in the hook"
printf 'K=%s\n' "$AWS" > es.env && G add es.env
G commit -q -m es > c5.out 2>&1
grep -q "se detuvo este commit" c5.out && ok "Spanish message" || { bad "no Spanish message"; cat c5.out; }
utf8 c5.out && ok "the hook's output is valid UTF-8" || bad "the hook's output is not UTF-8"
grep -q "Todavía no está" c5.out && ok "accents arrive intact" || bad "accents mangled"
G reset -q es.env && rm es.env

# 5. JSON to a pipe, with a non-ASCII path.
mkdir -p "dir é" && printf 'K=%s\n' "$AWS" > "dir é/k.env" && G add "dir é/k.env"
$TOOL --staged --format json > j.out 2>/dev/null
"$PY" -I -c "import json,sys; d=json.loads(open(sys.argv[1],'rb').read().decode('utf-8')); assert d['findings'][0]['file']=='dir é/k.env'" j.out 2>/dev/null \
  && ok "JSON to a pipe is UTF-8 and keeps the non-ASCII path" || { bad "JSON with a non-ASCII path"; head -c 400 j.out; echo; }
G reset -q "dir é/k.env" && rm -rf "dir é"

# 6. A different tool behind the hook is refused.
cp .git/hooks/pre-commit hook.bak
"$PY" -I -c "
import re,sys
p=sys.argv[1]; t=open(p).read()
open(p,'w').write(re.sub(r\"('--expect-sha256' ')[0-9a-f]{64}'\", r\"\g<1>\" + '0'*64 + \"'\", t))" .git/hooks/pre-commit
printf 'x\n' > x.txt && G add x.txt
G commit -q -m x > c6.out 2>&1 && bad "a wrong pinned hash let the commit through" || ok "a wrong pinned hash refuses the commit"
grep -q "run --install-hook again" c6.out && ok "and says how to repair the hook" || { bad "no repair hint"; cat c6.out; }
cp hook.bak .git/hooks/pre-commit

# 7. Uninstall, and someone else's hook.
$TOOL --uninstall-hook > u.out 2>&1 && [ ! -e .git/hooks/pre-commit ] && ok "uninstall removes the hook" || { bad "uninstall"; cat u.out; }
printf '#!/bin/sh\nexit 0\n' > .git/hooks/pre-commit
$TOOL --install-hook > f.out 2>&1; c=$?
[ "$c" -eq 2 ] && ok "install refuses someone else's hook (exit 2)" || bad "install exited $c on someone else's hook"
grep -q "add this line to it" f.out && ok "and prints the line to add" || bad "no line to add"
[ "$(cat .git/hooks/pre-commit)" = "$(printf '#!/bin/sh\nexit 0')" ] && ok "someone else's hook is untouched" || bad "someone else's hook was changed"

echo "hook-e2e: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
