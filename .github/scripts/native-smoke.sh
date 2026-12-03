#!/usr/bin/env bash
# Checks a native secret-scanner-cli binary against the jar it was built from:
# the same output on the demo fixture in every format, and self-verification of
# the binary itself (--self-sha256, --expect-sha256 and the reports' sha256).
#
# Usage: native-smoke.sh <binary> <jar> [file-to-hash]
#   file-to-hash defaults to <binary>; pass the jar to dry-run this script
#   locally with a wrapper that runs the jar as <binary>.
set -euo pipefail

BIN=$1
JAR=$2
ARTIFACT=${3:-$1}
# A bare file name would be looked up on PATH instead of run from here.
case "$BIN" in */*) ;; *) BIN="./$BIN" ;; esac
case "$ARTIFACT" in */*) ;; *) ARTIFACT="./$ARTIFACT" ;; esac
FIXTURE=src/test/resources/demo-fixture
ZEROS=0000000000000000000000000000000000000000000000000000000000000000

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

fail() { echo "native-smoke: FAIL: $*" >&2; exit 1; }
pass() { echo "native-smoke: ok: $*"; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# Runs a command, keeps stdout and stderr in files, and prints its exit code.
run() { local name=$1; shift; set +e; "$@" >"$T/$name.out" 2>"$T/$name.err"; local c=$?; set -e; echo "$c"; }
clean() { tr -d '\r' <"$1"; }

# A missing tool would make the comparisons below compare two empty outputs and pass.
for tool in java jq diff; do command -v "$tool" >/dev/null 2>&1 || fail "$tool is not on PATH"; done
[ -f "$BIN" ] || fail "no executable at $BIN"
[ -f "$ARTIFACT" ] || fail "no file to hash at $ARTIFACT"
[ -d "$FIXTURE" ] || fail "run from the repository root (no $FIXTURE)"
EXPECTED=$(sha "$ARTIFACT")

# ---- same behavior as the jar ----
[ "$(run nv "$BIN" --version)" = 0 ] || fail "--version exit code"
run jv java -jar "$JAR" --version >/dev/null
diff <(clean "$T/nv.out") <(clean "$T/jv.out") >/dev/null || fail "--version differs from the jar"
pass "--version: $(clean "$T/nv.out")"

# --no-banner first: --help prints and exits as soon as it is read.
[ "$(run nh "$BIN" --no-banner --help)" = 0 ] || fail "--help exit code"
run jh java -jar "$JAR" --no-banner --help >/dev/null
diff <(clean "$T/nh.out") <(clean "$T/jh.out") >/dev/null || fail "--help differs from the jar"
pass "--help matches the jar"

n=$(run nt "$BIN" "$FIXTURE" --quiet --no-banner)
j=$(run jt java -jar "$JAR" "$FIXTURE" --quiet --no-banner)
[ "$n" = 1 ] && [ "$j" = 1 ] || fail "text scan exit codes: native $n, jar $j (expected 1 and 1)"
grep -qE ': \[[A-Z_]+\] \[(high|medium)\] ' "$T/nt.out" || fail "text scan printed no finding"
diff <(clean "$T/nt.out") <(clean "$T/jt.out") || fail "text findings differ from the jar"
pass "text: $(grep -cE ': \[[A-Z_]+\] ' "$T/nt.out") finding(s), same as the jar"

run nj "$BIN" "$FIXTURE" --format json --no-fail >/dev/null
run jj java -jar "$JAR" "$FIXTURE" --format json --no-fail >/dev/null
diff <(jq -S '.findings' "$T/nj.out" | tr -d '\r') <(jq -S '.findings' "$T/jj.out" | tr -d '\r') || fail "json findings differ from the jar"
[ "$(jq -r '.tool.sha256' "$T/nj.out" | tr -d '\r')" = "$EXPECTED" ] || fail "json tool.sha256 is not the hash of $ARTIFACT"
pass "json: findings match, tool.sha256 is the artifact's hash"

run ns "$BIN" "$FIXTURE" --format sarif --no-fail >/dev/null
run js java -jar "$JAR" "$FIXTURE" --format sarif --no-fail >/dev/null
jq -e '.version == "2.1.0"' "$T/ns.out" >/dev/null || fail "sarif is not SARIF 2.1.0"
[ "$(jq '.runs[0].results | length' "$T/ns.out" | tr -d '\r')" = "$(jq '.runs[0].results | length' "$T/js.out" | tr -d '\r')" ] \
  || fail "sarif result count differs from the jar"
diff <(jq -S '[.runs[0].results[] | .partialFingerprints]' "$T/ns.out" | tr -d '\r') \
     <(jq -S '[.runs[0].results[] | .partialFingerprints]' "$T/js.out" | tr -d '\r') || fail "sarif fingerprints differ from the jar"
pass "sarif: same results and fingerprints"

# ---- self-verification of the artifact itself ----
[ "$(run self "$BIN" --self-sha256)" = 0 ] || fail "--self-sha256 failed: $(cat "$T/self.err")"
[ "$(clean "$T/self.out" | cut -d' ' -f1)" = "$EXPECTED" ] || fail "--self-sha256 printed $(clean "$T/self.out"), expected $EXPECTED"
pass "--self-sha256 = $EXPECTED"

[ "$(run good "$BIN" src/main --expect-sha256 "$EXPECTED" --quiet)" = 0 ] || fail "--expect-sha256 rejected the right hash: $(cat "$T/good.err")"
pass "--expect-sha256 accepts the right hash"

[ "$(run bad "$BIN" src/main --expect-sha256 "$ZEROS" --quiet)" = 2 ] || fail "--expect-sha256 did not exit 2 on a wrong hash"
grep -q "refusing to scan with an unexpected artifact" "$T/bad.err" || fail "wrong-hash message: $(cat "$T/bad.err")"
if [ "$ARTIFACT" = "$BIN" ]; then
  grep -q "the running executable is $EXPECTED" "$T/bad.err" || fail "native wrong-hash message does not name the executable: $(cat "$T/bad.err")"
fi
pass "--expect-sha256 refuses a wrong hash (exit 2)"

[ "$(run upper "$BIN" src/main --expect-sha256 "$(echo "$EXPECTED" | tr 'a-f' 'A-F')" --quiet)" = 0 ] || fail "--expect-sha256 is case-sensitive"
[ "$(run short "$BIN" src/main --expect-sha256 "${EXPECTED:0:63}" --quiet)" = 2 ] || fail "--expect-sha256 accepted 63 hex characters"
pass "--expect-sha256: uppercase accepted, 63 characters rejected"

echo "native-smoke: all checks passed for $BIN"
