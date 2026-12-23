#!/usr/bin/env bash
# Start DVWA (rootless podman), initialise its DB, log in, and print the cookie.
set -uo pipefail
PORT=8080
BASE="http://127.0.0.1:$PORT"
CJ=$(mktemp)
IMG=mirror.gcr.io/vulnerables/web-dvwa

echo "== starting DVWA on $BASE =="
podman rm -f dvwa >/dev/null 2>&1
podman run -d --name dvwa -p 127.0.0.1:$PORT:80 "$IMG" >/dev/null || { echo "run failed"; exit 1; }

echo "== waiting for the web server =="
for i in $(seq 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 "$BASE/login.php" 2>/dev/null)
  [ "$code" = "200" ] && break
  sleep 2
done
[ "$code" = "200" ] || { echo "DVWA did not come up (last code $code)"; podman logs dvwa | tail -20; exit 1; }
# MySQL inside the container needs a few more seconds after the port opens.
sleep 8

token() { grep -oE "user_token' value='[0-9a-f]+'" | grep -oE "[0-9a-f]{20,}" | head -1; }

echo "== creating / resetting the DVWA database =="
T=$(curl -s -c "$CJ" -b "$CJ" "$BASE/setup.php" | token)
curl -s -c "$CJ" -b "$CJ" --data-urlencode "create_db=Create / Reset Database" \
     --data-urlencode "user_token=$T" "$BASE/setup.php" -o /dev/null
sleep 3

echo "== logging in (admin/password) =="
T=$(curl -s -c "$CJ" -b "$CJ" "$BASE/login.php" | token)
curl -s -c "$CJ" -b "$CJ" -L \
     --data-urlencode "username=admin" --data-urlencode "password=password" \
     --data-urlencode "Login=Login" --data-urlencode "user_token=$T" \
     "$BASE/login.php" -o /dev/null

SID=$(grep -i PHPSESSID "$CJ" | awk '{print $NF}' | tail -1)
if [ -z "$SID" ]; then echo "login failed (no PHPSESSID)"; exit 1; fi

# Verify we are authenticated and set security to low via the cookie.
COOKIE="PHPSESSID=$SID; security=low"
check=$(curl -s -m 5 -H "Cookie: $COOKIE" "$BASE/vulnerabilities/sqli/?id=1&Submit=Submit")
if echo "$check" | grep -qi "login.php\|Login ::"; then
  echo "not authenticated — got the login page"; exit 1
fi
echo "== authenticated; DVWA ready =="
echo "DVWA_COOKIE=$COOKIE"
echo "$COOKIE" > ./dvwa_cookie.txt
