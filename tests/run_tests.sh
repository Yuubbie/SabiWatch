#!/usr/bin/env bash
# Sentinel v1.1 security tests. Needs: php (with pdo_sqlite), sqlite3 or php, curl.
# Runs the dashboard on PHP's built-in server against a throwaway SQLite database.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"; DB="$WORK/test.db"; JAR="$WORK/cookies"; PORT=8099; BASE="http://127.0.0.1:$PORT"
export SENTINEL_TEST_DSN="sqlite:$DB"
php -r '$p=new PDO(getenv("SENTINEL_TEST_DSN")); $p->exec(file_get_contents($argv[1]));' "$ROOT/tests/schema_sqlite.sql"
mkdir -p "$WORK/sess"
php -d session.save_path="$WORK/sess" -S 127.0.0.1:$PORT -t "$ROOT/dashboard" >"$WORK/server.log" 2>&1 &
SRV=$!; trap 'kill $SRV 2>/dev/null; rm -rf "$WORK"' EXIT; sleep 1
pass=0; failn=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1 (expected $3, got $2)"; failn=$((failn+1)); fi; }
contains() { if grep -q -- "$3" <<<"$2"; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1 (missing: $3)"; failn=$((failn+1)); fi; }
csrf() { curl -s -b "$JAR" -c "$JAR" "$BASE/login.php" | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -1; }
login() { local t; t=$(csrf); curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -b "$JAR" -c "$JAR" --data-urlencode "csrf=$t" --data-urlencode "username=$1" --data-urlencode "password=$2" "$BASE/login.php"; }

echo "--- admin and PC setup (CLI)"
echo "correct horse battery staple" | php "$ROOT/dashboard/lib/cli.php" add-admin ubong >/dev/null; check "add-admin succeeds" $? 0
echo "short" | php "$ROOT/dashboard/lib/cli.php" add-admin weak >/dev/null 2>&1; check "add-admin rejects password under 12 chars" $? 1
TOKEN=$(php "$ROOT/dashboard/lib/cli.php" add-pc client04 | sed -n 2p); check "add-pc prints a 48-char token" ${#TOKEN} 48
TOKEN2=$(php "$ROOT/dashboard/lib/cli.php" add-pc SERVER01 | sed -n 2p)
STORED=$(php -r '$p=new PDO(getenv("SENTINEL_TEST_DSN")); echo $p->query("SELECT token_hash FROM agents WHERE hostname=\"CLIENT04\"")->fetchColumn();')
check "token stored only as SHA-256 hash" "$STORED" "$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)"
check "cli.php refuses to run over the web" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/lib/cli.php")" 404

echo "--- dashboard sign-in"
check "overview redirects to login when signed out" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/index.php")" 302
check "machine page redirects to login when signed out" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/machine.php?id=1")" 302
check "baseline POST redirects to login when signed out" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/baseline.php")" 302
check "login without CSRF token is refused" "$(curl -s -b "$JAR" -c "$JAR" --data 'username=ubong&password=correct horse battery staple' "$BASE/login.php" | grep -c 'form expired')" 1
contains "session cookie is HttpOnly + SameSite=Strict" "$(curl -s -D - -o /dev/null "$BASE/login.php")" "HttpOnly; SameSite=Strict"
contains "wrong password shows generic message" "$(t=$(csrf); curl -s -b "$JAR" -c "$JAR" --data-urlencode "csrf=$t" --data-urlencode username=ubong --data-urlencode password=wrong "$BASE/login.php")" "Wrong username or password"
contains "unknown user shows the SAME message" "$(t=$(csrf); curl -s -b "$JAR" -c "$JAR" --data-urlencode "csrf=$t" --data-urlencode username=nobody --data-urlencode password=wrong "$BASE/login.php")" "Wrong username or password"
OLD=$(grep SENTINELSESS "$JAR" | awk '{print $7}')
check "correct password signs in" "$(login ubong 'correct horse battery staple')" "302 $BASE/index.php"
NEW=$(grep SENTINELSESS "$JAR" | awk '{print $7}')
[ "$OLD" != "$NEW" ] && [ -n "$NEW" ]; check "session ID changes at sign-in (no fixation)" $? 0
contains "overview loads when signed in" "$(curl -s -b "$JAR" "$BASE/index.php")" "Sign out"
check "logout via GET does nothing" "$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" "$BASE/logout.php"; curl -s -o /dev/null -w ' %{http_code}' -b "$JAR" "$BASE/index.php")" "302 200"
T=$(curl -s -b "$JAR" "$BASE/index.php" | sed -n 's/.*name="csrf" value="\([0-9a-f]*\)".*/\1/p' | head -1)
curl -s -o /dev/null -b "$JAR" -c "$JAR" --data-urlencode "csrf=$T" "$BASE/logout.php"
check "logout via POST + CSRF signs out" "$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" "$BASE/index.php")" 302

echo "--- lockout"
rm -f "$JAR"
for i in 1 2 3 4 5; do login ubong "wrong$i" >/dev/null; done
check "correct password refused while locked" "$(login ubong 'correct horse battery staple')" "200 "
LOCK=$(php -r '$p=new PDO(getenv("SENTINEL_TEST_DSN")); echo $p->query("SELECT locked_until IS NOT NULL FROM users WHERE username=\"ubong\"")->fetchColumn();')
check "account locked after 5 wrong passwords" "$LOCK" 1
php -r '$p=new PDO(getenv("SENTINEL_TEST_DSN")); $p->exec("UPDATE users SET locked_until=NULL");'
check "sign-in works again after the lock ends" "$(login ubong 'correct horse battery staple')" "302 $BASE/index.php"

echo "--- ingest with per-computer tokens"
REPORT=$(python3 -c 'import json,sys;r=json.load(open(sys.argv[1]));r.pop("demo",None);r["host"]["name"]="CLIENT04";print(json.dumps(r))' "$ROOT/demo/CLIENT02-DEMO.json")
post() { curl -s -o /dev/null -w '%{http_code}' -H "X-Sentinel-Token: $1" -H 'Content-Type: application/json' --data-binary "$2" "$BASE/ingest.php"; }
check "own token + own name accepted" "$(post "$TOKEN" "$REPORT")" 200
check "another PC's token for this name refused" "$(post "$TOKEN2" "$REPORT")" 403
check "random token refused" "$(post "$(php -r 'echo bin2hex(random_bytes(24));')" "$REPORT")" 401
check "missing token refused" "$(curl -s -o /dev/null -w '%{http_code}' --data-binary "$REPORT" "$BASE/ingest.php")" 401
check "shared token refused when ALLOW_SHARED_TOKEN=false" "$(post 'ChangeThisToken-UseALongRandomValue' "$REPORT")" 401
php "$ROOT/dashboard/lib/cli.php" revoke-pc CLIENT04 >/dev/null
check "revoked token refused" "$(post "$TOKEN" "$REPORT")" 401
LAST=$(php -r '$p=new PDO(getenv("SENTINEL_TEST_DSN")); echo $p->query("SELECT last_used IS NOT NULL FROM agents WHERE hostname=\"CLIENT04\"")->fetchColumn();')
check "last_used recorded for the PC" "$LAST" 1

echo "--- demo import (CLI)"
php "$ROOT/dashboard/lib/cli.php" import-demo "$ROOT/demo/SERVER01-DEMO.json" >/dev/null; check "demo report imports" $? 0
php "$ROOT/dashboard/lib/cli.php" import-demo <(python3 -c 'import json,sys;r=json.load(open(sys.argv[1]));r.pop("demo");print(json.dumps(r))' "$ROOT/demo/SERVER01-DEMO.json") >/dev/null 2>&1; check "non-demo file refused by import-demo" $? 1

echo; echo "$pass passed, $failn failed"; [ $failn -eq 0 ]
