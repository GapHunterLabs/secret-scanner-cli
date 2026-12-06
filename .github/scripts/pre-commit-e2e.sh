#!/usr/bin/env bash
# End-to-end check of the pre-commit framework hook: a real repository with a
# .pre-commit-config.yaml that points at this checkout, `pre-commit install`, and
# real `git commit`s run through pre-commit's own hook.
#
# Usage: pre-commit-e2e.sh <this repository, committed> <empty work dir>
# Needs git, Java 21 and pre-commit (or set PRE_COMMIT to the command that runs it).
# The launcher downloads the release jar of its VERSION unless SECRET_SCANNER_CLI_JAR
# names a local copy with the pinned SHA-256 (what CI does on a release PR, before
# that release exists).
set -u
HOOK_REPO=$(cd "$1" && (pwd -W 2>/dev/null || pwd)) || exit 2
WORK=$2
PRE_COMMIT=${PRE_COMMIT:-pre-commit}
REV=$(git -C "$HOOK_REPO" rev-parse HEAD) || exit 2
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK" || exit 2
export PRE_COMMIT_HOME="$WORK/.pre-commit-home"

G() { git -c user.name=e2e -c user.email=e2e@example.invalid -c commit.gpgsign=false "$@"; }
passed=0; failed=0
ok() { echo "pre-commit-e2e: ok: $*"; passed=$((passed + 1)); }
bad() { echo "pre-commit-e2e: FAIL: $*"; failed=$((failed + 1)); }

# Fake credentials, assembled from pieces so no complete token is committed.
AWS="AKIA""Q7LM2XV9RT4KP8WZ"

config() {  # config [args...]: the hook with these args, committed
  {
    echo "repos:"
    echo "- repo: $HOOK_REPO"
    echo "  rev: $REV"
    echo "  hooks:"
    echo "  - id: secret-scanner-cli"
    if [ $# -gt 0 ]; then
      printf '    args: ['
      local sep=""
      for a in "$@"; do printf '%s"%s"' "$sep" "$a"; sep=", "; done
      echo "]"
    fi
  } > .pre-commit-config.yaml
  G add .pre-commit-config.yaml
  G commit -q --no-verify -m "config $*" > /dev/null
}

git init -q . && git config core.autocrlf false
config
$PRE_COMMIT install > install.out 2>&1 && ok "pre-commit install" || { bad "pre-commit install failed"; cat install.out; }

# 1. A clean commit goes through (the first run installs the hook and gets the jar).
printf 'name=demo\n' > app.properties && G add app.properties
G commit -q -m clean > c1.out 2>&1 && ok "a clean commit goes through" || { bad "a clean commit was refused"; cat c1.out; }

# 2. A key in .env.local stops the commit and is never printed in full.
printf 'AWS_ACCESS_KEY_ID=%s\n' "$AWS" > .env.local && G add .env.local
before=$(git rev-list --count HEAD)
G commit -q -m key > c2.out 2>&1 && bad "a commit with a key went through" || ok "a commit with a key is refused"
grep -q "AWS_ACCESS_KEY" c2.out && ok "the rule is named" || { bad "no rule in the output"; cat c2.out; }
grep -q "this commit was stopped" c2.out && ok "the message says the commit was stopped" || { bad "no 'stopped' message"; cat c2.out; }
grep -q "$AWS" c2.out && bad "the key was printed in full" || ok "the key is never printed in full"
[ "$(git rev-list --count HEAD)" = "$before" ] && ok "no commit was made" || bad "a commit was made"
# The --explain hint names a command that runs this same tool: run it as printed.
hint=$(sed -n 's/.*(https[^)]*)\. \(.*\) --explain AWS_ACCESS_KEY lists every step\.$/\1/p' c2.out | head -n1)
# The launcher runs the release jar of its VERSION; up to 0.4.3 that jar printed the generic name.
pinned=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$HOOK_REPO/pre-commit/secret_scanner_pre_commit.py")
newest=$(printf '%s\n' 0.4.3 "$pinned" | sort -V | tail -n1)
if [ -z "${SECRET_SCANNER_CLI_JAR:-}" ] && [ -n "$pinned" ] && [ "$newest" = 0.4.3 ]; then
  echo "pre-commit-e2e: skip: the --explain hint (the launcher pins $pinned, whose jar predates it)"
elif [ "$hint" != "secret-scanner-cli" ] && case "$hint" in *secret-scanner-cli*) true ;; *) false ;; esac; then
  ok "the --explain hint names this tool ($hint)"
  if eval "$hint --explain AWS_ACCESS_KEY" > explain.out 2>&1 && head -n1 explain.out | grep -q "^AWS_ACCESS_KEY (high)"; then
    ok "and that command runs --explain"
  else
    bad "the hinted command does not run"; cat explain.out
  fi
else
  bad "no runnable --explain hint (got '$hint')"; grep -- "--explain" c2.out
fi
G reset -q .env.local && rm .env.local

# 3. A name + entropy guess alone is listed and does not block (the default fail level is high).
printf 'db.password=Xk9mQ2pL8vRnZ4wT7Ba3\n' > db.properties && G add db.properties
G commit -q -m medium > c3.out 2>&1 && ok "a commit with only a guess goes through" || { bad "a guess-only commit was refused"; cat c3.out; }
grep -q "the commit can go ahead" c3.out && ok "and the guess is reported" || { bad "no go-ahead message"; cat c3.out; }

# 4. The hook's args reach the tool: --fail-on medium makes a guess block.
config --fail-on medium
printf 'db.password=Qp4ZxW8nTr2LmK7vBc9Y\n' > db.properties && G add db.properties
G commit -q -m medium2 > c4.out 2>&1 && bad "--fail-on medium did not block a guess" || ok "args: --fail-on medium blocks a guess"

# 5. args: --lang es.
config --lang es
printf 'K=%s\n' "$AWS" > es.env && G add es.env
G commit -q -m es > c5.out 2>&1
grep -q "se detuvo este commit" c5.out && ok "args: --lang es gives the Spanish message" || { bad "no Spanish message"; cat c5.out; }
G reset -q es.env && rm es.env
config

# 6. A jar that is not the release jar is never run.
printf 'not a jar\n' > wrong.jar
printf 'name=demo3\n' > app.properties && G add app.properties
SECRET_SCANNER_CLI_JAR="$WORK/wrong.jar" G commit -q -m wrong > c6.out 2>&1 && bad "a wrong jar let the commit through" || ok "a wrong jar refuses the commit"
grep -q "SHA-256 differs" c6.out && ok "and says why" || { bad "no reason given"; cat c6.out; }
G reset -q app.properties && G checkout -q -- app.properties

# 7. After the first download the jar is kept: no network needed (a dead proxy proves it).
if [ -z "${SECRET_SCANNER_CLI_JAR:-}" ]; then
  printf 'name=demo4\n' > app.properties && G add app.properties
  HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 G commit -q -m offline > c7.out 2>&1 \
    && ok "later commits run from the kept copy, offline" || { bad "a later commit needed the network"; cat c7.out; }
else
  echo "pre-commit-e2e: skip: the kept copy (SECRET_SCANNER_CLI_JAR is set, nothing was downloaded)"
fi

echo "pre-commit-e2e: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
