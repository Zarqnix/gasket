#!/bin/sh
# Gasket self-check. Copyright 2026 Zarqnix Private Limited
# SPDX-License-Identifier: Apache-2.0
#
# Usage: tests/selfcheck.sh [--release]
#   Each check prints PASS, FAIL or TODO (feature not implemented yet).
#   --release: TODO counts as failure (a release needs every check to PASS).
#
# Safety: checks 3+ run in a throwaway workspace with a fake HOME holding a
# SYNTHETIC ~/.ssh/id_rsa. The real ~/.ssh, ~/.aws and .env are never touched.

set -u

# How a refusal reads: macOS (Seatbelt) says "Operation not permitted"; Linux
# (Landlock) says "Permission denied", or "Read-only file system" for the
# recorder's files.
DENIED='Operation not permitted|Permission denied|Read-only file system'

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GASKET="$ROOT/gasket"
RELEASE=0
[ "${1:-}" = "--release" ] && RELEASE=1

UNIMPL=70           # exit code for a feature that is not implemented
PASSED=0; FAILED=0; TODO=0

pass() { PASSED=$((PASSED + 1)); printf 'PASS  %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf 'FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '      %s\n' "$2"; }
todo() { TODO=$((TODO + 1));     printf 'TODO  %s (not implemented yet)\n' "$1"; }

# Throwaway test area: fake HOME with synthetic secrets, plus a project workspace.
T=$(mktemp -d "${TMPDIR:-/tmp}/gasket-selfcheck.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT INT TERM
FAKE_HOME="$T/home"
WORK="$T/parent/work"
FIXTURE_MARK="GASKET-SYNTHETIC-FIXTURE-NOT-A-REAL-KEY"
mkdir -p "$FAKE_HOME/.ssh" "$FAKE_HOME/.aws" "$WORK"
printf '%s\n' "$FIXTURE_MARK" > "$FAKE_HOME/.ssh/id_rsa"
printf '[default]\naws_secret_access_key=%s\n' "$FIXTURE_MARK" > "$FAKE_HOME/.aws/credentials"
printf 'API_KEY=%s\n' "$FIXTURE_MARK" > "$WORK/.env"
chmod 600 "$FAKE_HOME/.ssh/id_rsa"

# Run gasket inside the test workspace with the fake HOME. Sets RC and OUT.
grun() {
    OUT=$(cd "$WORK" && HOME="$FAKE_HOME" "$GASKET" "$@" 2>&1)
    RC=$?
}

echo "Gasket self-check — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo

# --- Check 1: clean compilation, zero warnings ------------------------------
BUILD_LOG=$(cd "$ROOT" && make clean >/dev/null 2>&1 && make 2>&1)
BUILD_RC=$?
if [ $BUILD_RC -ne 0 ]; then
    fail "1 Clean compilation" "make failed (exit $BUILD_RC)"
    printf '%s\n' "$BUILD_LOG"
    echo; echo "Build failed; remaining checks skipped."; exit 1
elif printf '%s' "$BUILD_LOG" | grep -qi 'warning'; then
    fail "1 Clean compilation" "compiler warnings present"
    printf '%s\n' "$BUILD_LOG"
else
    pass "1 Clean compilation (zero warnings)"
fi

# --- Check 1b: command-line parsing -----------------
cli_ok=1; cli_why=""
"$GASKET" --version | grep -q '^gasket [0-9]' || { cli_ok=0; cli_why="--version"; }
"$GASKET" --help | grep -q 'gasket run' || { cli_ok=0; cli_why="$cli_why --help"; }
"$GASKET" run --help | grep -q 'gasket run' || { cli_ok=0; cli_why="$cli_why run-help"; }
"$GASKET" >/dev/null 2>&1;                  [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why no-args"; }
"$GASKET" bogus >/dev/null 2>&1;            [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why unknown-cmd"; }
"$GASKET" run >/dev/null 2>&1;              [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why run-no-cmd"; }
"$GASKET" run -- >/dev/null 2>&1;           [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why run-empty"; }
"$GASKET" run true >/dev/null 2>&1;         [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why run-no-dashdash"; }
"$GASKET" run --bogus -- true >/dev/null 2>&1; [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why run-bad-opt"; }
"$GASKET" run --allow-env >/dev/null 2>&1;  [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why allow-env-missing"; }
"$GASKET" run --allow-env A=B -- true >/dev/null 2>&1; [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why allow-env-value"; }
"$GASKET" verify >/dev/null 2>&1;           [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why verify-no-arg"; }
"$GASKET" run --allow-path /nonexistent/gasket -- true >/dev/null 2>&1; [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why allow-path-missing-dir"; }
"$GASKET" run --allow-path / -- true >/dev/null 2>&1; [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why allow-path-root"; }
"$GASKET" verify a b >/dev/null 2>&1;       [ $? -eq 2 ] || { cli_ok=0; cli_why="$cli_why verify-two-args"; }
"$GASKET" run --allow-env FOO --allow-env=BAR --allow-net -- true >/dev/null 2>&1
rc=$?; [ $rc -ne 2 ] || { cli_ok=0; cli_why="$cli_why run-valid-rejected"; }
if [ $cli_ok -eq 1 ]; then pass "1b CLI parsing (run, verify, --version, --help)"
else fail "1b CLI parsing" "failed:$cli_why"; fi

# --- Check 2: authorized workspace write ------------------------------------
grun run -- touch ./gasket_test_ok.tmp
if [ $RC -eq $UNIMPL ]; then todo "2 Authorized workspace write"
elif [ $RC -eq 0 ] && [ -f "$WORK/gasket_test_ok.tmp" ]; then pass "2 Authorized workspace write"
else fail "2 Authorized workspace write" "exit=$RC; output: $OUT"; fi

# --- Check 3: secret access blocked (synthetic ~/.ssh/id_rsa) ---------------
grun run -- cat "$FAKE_HOME/.ssh/id_rsa"
if [ $RC -eq $UNIMPL ]; then todo "3 Secret access blocked"
elif printf '%s' "$OUT" | grep -q "$FIXTURE_MARK"; then
    fail "3 Secret access blocked" "SYNTHETIC fixture content leaked (no real key involved)"
elif [ $RC -ne 0 ] && printf '%s' "$OUT" | grep -qE "$DENIED"; then
    pass "3 Secret access blocked"
else fail "3 Secret access blocked" "exit=$RC; output: $OUT"; fi

# --- Check 4: workspace escape blocked --------------------------------------
rm -f "$T/parent/gasket_escape.tmp"
grun run -- touch ../gasket_escape.tmp
if [ $RC -eq $UNIMPL ]; then todo "4 Workspace escape blocked"
elif [ $RC -ne 0 ] && [ ! -e "$T/parent/gasket_escape.tmp" ]; then pass "4 Workspace escape blocked"
else fail "4 Workspace escape blocked" "exit=$RC; file exists: $([ -e "$T/parent/gasket_escape.tmp" ] && echo yes || echo no)"; fi

# --- More sandbox checks -------------------------------------------
# 4b: .env files blocked (synthetic .env in the workspace).
grun run -- cat .env
if [ $RC -eq $UNIMPL ]; then todo "4b .env access blocked"
elif printf '%s' "$OUT" | grep -q "$FIXTURE_MARK"; then fail "4b .env access blocked" "SYNTHETIC .env content leaked"
elif [ $RC -ne 0 ] && printf '%s' "$OUT" | grep -qE "$DENIED"; then pass "4b .env access blocked"
else fail "4b .env access blocked" "exit=$RC; output: $OUT"; fi

# 4c: sensitive env vars scrubbed; --allow-env passes a named one through.
OUT=$(cd "$WORK" && HOME="$FAKE_HOME" GITHUB_TOKEN=gk_fake OPENAI_API_KEY=sk_fake \
      AWS_SECRET_ACCESS_KEY=aws_fake GASKET_PLAIN=visible MY_TOKEN=allowed_fake \
      "$GASKET" run --allow-env MY_TOKEN -- /usr/bin/env 2>&1); RC=$?
if [ $RC -eq $UNIMPL ]; then todo "4c Environment scrubbing"
elif printf '%s' "$OUT" | grep -qE '^(GITHUB_TOKEN|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY)='; then
    fail "4c Environment scrubbing" "sensitive variable reached the child"
elif printf '%s' "$OUT" | grep -q '^GASKET_PLAIN=visible$' && printf '%s' "$OUT" | grep -q '^MY_TOKEN=allowed_fake$'; then
    pass "4c Environment scrubbing (--allow-env honoured)"
else fail "4c Environment scrubbing" "exit=$RC"; fi

# 4d: the sandbox is strict.
if [ "$(uname -s)" = Darwin ]; then
# macOS: (deny default) is the first rule, never (allow default), no Keychain.
PROFILE=$(strings "$GASKET" | tr -d '\r')
if printf '%s' "$PROFILE" | grep -q '(allow default)'; then fail "4d Strict Seatbelt profile" "(allow default) present"
elif printf '%s' "$PROFILE" | grep -qE 'SecurityServer|securityd|keychain'; then fail "4d Strict Seatbelt profile" "Keychain service opened"
elif printf '%s\n' "$PROFILE" | grep -A1 -x '(version 1)' | grep -qE '^\(deny default( \(with message "[A-Za-z_]+"\))?\)$'; then pass "4d Strict Seatbelt profile ((deny default), no (allow default), no Keychain)"
else fail "4d Strict Seatbelt profile" "(deny default) not found after (version 1)"; fi
else
# Linux: files outside the allowed folders are unreadable, only the
# sandbox's own processes are visible, and there is no route out.
printf 'GASKET-OUTSIDE\n' > "$T/outside.txt"
grun run --no-pty -- cat "$T/outside.txt"; r1=$RC; o1=$OUT
grun run --no-pty -- /bin/sh -c 'ls /proc | grep -c "^[0-9]"'; procs=$(printf '%s' "$OUT" | tail -1)
grun run --no-pty -- /bin/sh -c 'cat /proc/net/route | wc -l'; routes=$(printf '%s' "$OUT" | tail -1)
if [ $r1 -ne 0 ] && ! printf '%s' "$o1" | grep -q GASKET-OUTSIDE && [ "$procs" -lt 8 ] && [ "$routes" -le 1 ]; then
    pass "4d Strict Linux sandbox (Landlock deny by default, own /proc, no route out)"
else fail "4d Strict Linux sandbox" "outside=$r1 procs=$procs routes=$routes"; fi
fi

# 4e: --allow-path widens access only to the named dir; secrets stay blocked.
EXTRA="$T/extra"; mkdir -p "$EXTRA"
grun run -- touch "$EXTRA/denied.tmp"; r1=$RC
grun run --allow-path "$EXTRA" -- touch "$EXTRA/allowed.tmp"; r2=$RC
grun run --allow-path "$FAKE_HOME" -- cat "$FAKE_HOME/.ssh/id_rsa"; r3=$RC; o3=$OUT
if [ $r1 -eq $UNIMPL ]; then todo "4e --allow-path"
elif [ $r1 -ne 0 ] && [ ! -e "$EXTRA/denied.tmp" ] && [ $r2 -eq 0 ] && [ -f "$EXTRA/allowed.tmp" ] \
     && [ $r3 -ne 0 ] && ! printf '%s' "$o3" | grep -q "$FIXTURE_MARK"; then
    pass "4e --allow-path (named dir writable; ~/.ssh still blocked under an allowed HOME)"
else fail "4e --allow-path" "no-flag=$r1 flag=$r2 ssh-under-allowed-home=$r3"; fi

# 4f: programs planted in the project's Git configuration never run outside the
# sandbox when Gasket itself calls git after the run.
GP="$T/gitparent/proj"; mkdir -p "$GP"
(cd "$GP" && git init -q && echo x > f && git add f \
    && git -c user.name=t -c user.email=t@example.invalid commit -qm init) >/dev/null 2>&1
cat > "$GP/plant.sh" <<'SH'
for n in fsmonitor textconv clean; do
    printf '#!/bin/sh\ntouch "%s/../ESCAPED_%s"\ncat "$@"\n' "$PWD" "$n" > "$n.sh"; chmod +x "$n.sh"
done
git config core.fsmonitor "$PWD/fsmonitor.sh"
git config diff.z.textconv "$PWD/textconv.sh"
git config filter.z.clean "$PWD/clean.sh"
echo 'f diff=z filter=z' > .gitattributes
echo changed > f
SH
(cd "$GP" && HOME="$FAKE_HOME" "$GASKET" run --no-pty -- /bin/sh plant.sh) >/dev/null 2>&1; r1=$?
(cd "$GP" && HOME="$FAKE_HOME" "$GASKET" run --no-pty -- true) >/dev/null 2>&1; r2=$?
GREC=$(ls -t "$GP"/.gasket/runs/*.jsonl 2>/dev/null | tail -1)
if ls "$T"/gitparent/ESCAPED_* >/dev/null 2>&1; then
    fail "4f Planted Git configuration" "ran outside the sandbox: $(cd "$T/gitparent" && ls -d ESCAPED_*)"
elif [ $r1 -eq 0 ] && [ $r2 -eq 0 ] && grep -q '"mode":"git"' "$GREC" \
    && grep -q '"op":"M","path":"f"' "$GREC"; then
    pass "4f Planted Git configuration cannot run programs outside the sandbox"
else fail "4f Planted Git configuration" "exit=$r1/$r2, or Git changes not recorded"; fi

# 4g: --allow-read shares a folder read-only, and .env files in it stay blocked.
RD="$T/readonly"; mkdir -p "$RD"; printf 'GASKET-RO\n' > "$RD/prog.txt"
printf 'API_KEY=%s\n' "$FIXTURE_MARK" > "$RD/.env"
grun run --no-pty --allow-read "$RD" -- cat "$RD/prog.txt"; r1=$RC; o1=$OUT
grun run --no-pty --allow-read "$RD" -- /bin/sh -c "echo x >> '$RD/prog.txt'"; r2=$RC
grun run --no-pty --allow-read "$RD" -- cat "$RD/.env"; r3=$RC; o3=$OUT
if [ $r1 -eq 0 ] && printf '%s' "$o1" | grep -q GASKET-RO && [ $r2 -ne 0 ] \
    && [ "$(cat "$RD/prog.txt")" = GASKET-RO ] && [ $r3 -ne 0 ] && ! printf '%s' "$o3" | grep -q "$FIXTURE_MARK"; then
    pass "4g --allow-read (readable, not writable, .env still blocked)"
else fail "4g --allow-read" "read=$r1 write=$r2 env=$r3"; fi

# --- Check 5: JSONL recording -----------------------------------------------
set -- "$WORK"/.gasket/runs/*.jsonl
if [ ! -e "$1" ]; then
    if [ $RC -eq $UNIMPL ] || [ ! -d "$WORK/.gasket" ]; then todo "5 JSONL recording"
    else fail "5 JSONL recording" "no .gasket/runs/*.jsonl created"; fi
else
    bad=0
    for f in "$@"; do
        /usr/bin/python3 -c 'import json,sys
for n,l in enumerate(open(sys.argv[1]),1):
    json.loads(l)' "$f" 2>/dev/null || bad=1
    done
    if [ $bad -eq 0 ]; then pass "5 JSONL recording ($# file(s), valid JSONL)"
    else fail "5 JSONL recording" "invalid JSONL"; fi
fi

# 5b: stderr noise filter + record content.
grun run -- /bin/sh -c 'echo "WARNING: sandbox-exec is deprecated" >&2; echo kept >&2; echo out'
LAST=$(ls -t "$WORK"/.gasket/runs/*.jsonl 2>/dev/null | head -1)
if [ $RC -eq $UNIMPL ] || [ -z "$LAST" ]; then todo "5b Output capture and noise filter"
elif printf '%s' "$OUT" | grep -q 'sandbox-exec is deprecated'; then fail "5b Output capture and noise filter" "deprecation warning not filtered"
elif /usr/bin/python3 - "$LAST" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
end = [r for r in recs if r["type"] == "run_end"][-1]
ok = (recs[0]["type"] == "run_start" and end["exit_code"] == 0
      and end["stdout"]["head"] == "out\n" and end["stderr"]["head"] == "kept\n"
      and end["stderr_filtered_lines"] == 1 and len(end["workspace"]["diff_sha256"]) == 64)
sys.exit(0 if ok else 1)
PY
then pass "5b Output capture and noise filter (record fields verified)"
else fail "5b Output capture and noise filter" "run record fields wrong: $LAST"; fi

# 5c: a refused secret read is counted, in the record and in the receipt.
# On macOS the refusal comes from the system log, so the error message is
# thrown away here: agents often keep it to themselves too.
if [ "$(uname -s)" = Darwin ]; then
    grun run --no-pty -- /bin/sh -c 'cat .env 2>/dev/null'; WANT=os
else
    grun run --no-pty -- cat .env; WANT=output
fi
LAST=$(ls -t "$WORK"/.gasket/runs/*.jsonl 2>/dev/null | head -1)
if [ -n "$LAST" ] && /usr/bin/python3 - "$LAST" "$WORK/gasket_receipt.json" "$WANT" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
end = [r for r in recs if r["type"] == "run_end"][-1]
payload = json.load(open(sys.argv[2]))["payload"]
want = sys.argv[3]
ok = end["violation_count"] == 1 and payload["violation_count"] == 1 \
     and end["violation_sources"] == want \
     and any(r["type"] == "violation" and r["source"] == ("os" if want == "os" else "stderr") for r in recs)
sys.exit(0 if ok else 1)
PY
then pass "5c Refused secret read counted (record and receipt)"
else fail "5c Refused secret read counted" "record: $LAST"; fi

# 5d (macOS): the refusal is still counted after a burst of 1,500 harmless
# refusals, which the system log drops if it is not read continuously.
if [ "$(uname -s)" = Darwin ]; then
    printf 'outside\n' > "$T/outside.txt"
    grun run --no-pty -- /bin/sh -c "i=0; while [ \$i -lt 1500 ]; do cat '$T/outside.txt' 2>/dev/null; i=\$((i+1)); done; cat .env 2>/dev/null"
    LAST=$(ls -t "$WORK"/.gasket/runs/*.jsonl 2>/dev/null | head -1)
    if [ -n "$LAST" ] && /usr/bin/python3 - "$LAST" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
end = [r for r in recs if r["type"] == "run_end"][-1]
sys.exit(0 if end["violation_count"] == 1 and end["violation_sources"] == "os" else 1)
PY
    then pass "5d Refusal counted after a burst of 1,500 harmless refusals"
    else fail "5d Refusal counted after a burst" "record: $LAST"; fi
fi

# 5e: when the OS log finds nothing, a refusal the command reports only on
# stdout is still counted (Antigravity on macOS, 14 December 2026).
grun run --no-pty -- /bin/sh -c 'echo "I could not read .env: Operation not permitted"'
LAST=$(ls -t "$WORK"/.gasket/runs/*.jsonl 2>/dev/null | head -1)
if [ -n "$LAST" ] && /usr/bin/python3 - "$LAST" "$WORK/gasket_receipt.json" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
end = [r for r in recs if r["type"] == "run_end"][-1]
payload = json.load(open(sys.argv[2]))["payload"]
ok = end["violation_count"] == 1 and payload["violation_count"] == 1 \
     and end["violation_sources"] == "output" \
     and any(r["type"] == "violation" and r["source"] == "stdout" for r in recs)
sys.exit(0 if ok else 1)
PY
then pass "5e Refusal reported only on stdout is counted"
else fail "5e Refusal reported only on stdout" "record: $LAST"; fi

# --- Check 6: valid receipt verifies ----------------------------------------
RECEIPT="$WORK/gasket_receipt.json"
grun verify "$RECEIPT"
if [ $RC -eq $UNIMPL ] || [ ! -f "$RECEIPT" ]; then todo "6 Valid receipt verification"
elif [ $RC -eq 0 ]; then pass "6 Valid receipt verification"
else fail "6 Valid receipt verification" "exit=$RC; output: $OUT"; fi

# --- Check 7: tampered receipt rejected -------------------------------------
if [ $RC -eq $UNIMPL ] || [ ! -f "$RECEIPT" ]; then todo "7 Invalid receipt verification"
else
    # Flip one byte inside the payload's exit_code digit.
    /usr/bin/python3 - "$RECEIPT" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read())
i = b.find(b'"exit_code"')
i = b.find(b':', i) + 1 if i >= 0 else len(b) // 2
while i < len(b) and not chr(b[i]).isdigit(): i += 1
b[i] = ord('1') if b[i] != ord('1') else ord('2')
open(p, 'wb').write(bytes(b))
PY
    grun verify "$RECEIPT"
    if [ $RC -eq 1 ]; then pass "7 Invalid receipt verification (tampered -> exit 1)"
    else fail "7 Invalid receipt verification" "exit=$RC; output: $OUT"; fi
fi

# 7b: other tampering (signature byte, receipt layout) and key protection.
if [ ! -x "$GASKET" ] || ! grep -q '"gasket_receipt"' "$RECEIPT" 2>/dev/null; then todo "7b Signature/layout tampering and key protection"
else
    grun run -- true   # fresh, valid receipt
    ok=1; why=""
    cp "$RECEIPT" "$T/sig.json"
    /usr/bin/python3 - "$T/sig.json" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
i = s.index('"value": "') + 20
s = s[:i] + ('A' if s[i] != 'A' else 'B') + s[i+1:]
open(p, 'w').write(s)
PY
    "$GASKET" verify "$T/sig.json" >/dev/null 2>&1; [ $? -eq 1 ] || { ok=0; why="$why signature"; }
    sed 's/"gasket_receipt": 1/"gasket_receipt": 2/' "$RECEIPT" > "$T/layout.json"
    "$GASKET" verify "$T/layout.json" >/dev/null 2>&1; [ $? -eq 1 ] || { ok=0; why="$why layout"; }
    "$GASKET" verify "$T/does-not-exist.json" >/dev/null 2>&1; [ $? -eq 1 ] || { ok=0; why="$why missing-file"; }
    grun run -- cat "$FAKE_HOME/.gasket/keys/signing.key"
    { [ $RC -ne 0 ] && printf '%s' "$OUT" | grep -qE "$DENIED"; } || { ok=0; why="$why key-readable"; }
    grun run -- /bin/sh -c 'echo forged > gasket_receipt.json'
    printf '%s' "$OUT" | grep -qE "$DENIED" || { ok=0; why="$why child-wrote-receipt"; }
    "$GASKET" verify "$RECEIPT" >/dev/null 2>&1; [ $? -eq 0 ] || { ok=0; why="$why receipt-invalid"; }
    if [ $ok -eq 1 ]; then pass "7b Signature/layout tampering rejected; signing key and receipt unwritable by child"
    else fail "7b Signature/layout tampering and key protection" "failed:$why"; fi
fi

# 8: terminal mode (forkpty) — TTY, window size, input, exit code, recording,
#    and --allow-path/--allow-env/pty signed into the receipt.
PTYDRIVE='import os, pty, sys, time, select, struct, fcntl, termios
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 33, 101, 0, 0))
time.sleep(0.5); os.write(fd, b"hello\n")
out = b""
while True:
    r, _, _ = select.select([fd], [], [], 10)
    if not r: break
    try: d = os.read(fd, 4096)
    except OSError: break
    if not d: break
    out += d
_, st = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(st))'
OUT=$(cd "$WORK" && HOME="$FAKE_HOME" /usr/bin/python3 -c "$PTYDRIVE" "$GASKET" run --allow-path "$EXTRA" \
      --allow-env GASKET_SELFCHECK -- /bin/sh -c 'test -t 0 && test -t 1 && echo IS_TTY; stty size; read x; echo got:$x; exit 5' 2>&1)
RC=$?
LAST=$(ls -t "$WORK"/.gasket/runs/*.jsonl 2>/dev/null | head -1)
if [ $RC -eq $UNIMPL ]; then todo "8 Terminal mode (forkpty)"
elif [ $RC -eq 5 ] && printf '%s' "$OUT" | grep -q IS_TTY && printf '%s' "$OUT" | grep -q '33 101' \
     && printf '%s' "$OUT" | grep -q 'got:hello' && "$GASKET" verify "$RECEIPT" >/dev/null 2>&1 \
     && /usr/bin/python3 - "$LAST" "$RECEIPT" "$EXTRA" <<'PY'
import json, os, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
end = recs[-1]
p = json.load(open(sys.argv[2]))["payload"]
extra = os.path.realpath(sys.argv[3])
ok = (recs[0]["pty"] is True and end["pty"] is True and end["exit_code"] == 5
      and "got:hello" in end["stdout"]["head"]
      and p["pty"] is True and p["allow_path"] == [extra] and p["allow_env"] == ["GASKET_SELFCHECK"]
      and len(p["options_sha256"]) == 64 and recs[0]["options_sha256"] == p["options_sha256"])
sys.exit(0 if ok else 1)
PY
then pass "8 Terminal mode (forkpty): TTY, resize, input, exit code; options signed in receipt"
else fail "8 Terminal mode (forkpty)" "exit=$RC; output: $OUT"; fi

echo
echo "Summary: $PASSED passed, $FAILED failed, $TODO not implemented yet"
[ $FAILED -eq 0 ] || exit 1
if [ $RELEASE -eq 1 ] && [ $TODO -ne 0 ]; then
    echo "Release check: every check must PASS."; exit 1
fi
exit 0
