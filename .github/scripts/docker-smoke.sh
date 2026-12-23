#!/usr/bin/env bash
# docker-smoke.sh IMAGE: start the image and check what only breaks in a container.
# DOCKER can hold another command, e.g. DOCKER="pkexec /usr/bin/docker".
set -uo pipefail
image=$1
read -ra docker <<<"${DOCKER:-docker}"
port=18090 name=attackcanvas-smoke-$$ base=http://127.0.0.1:18090 bad=0
"${docker[@]}" run -d --rm --name "$name" -e ATTACKCANVAS_TOKEN=smoke -p "127.0.0.1:$port:8081" "$image" >/dev/null || exit 1
trap '"${docker[@]}" stop "$name" >/dev/null' EXIT
api() { curl -s -m 60 -H 'Authorization: Bearer smoke' -H 'Content-Type: application/json' "$@"; }
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; bad=1; fi; }

for _ in $(seq 40); do curl -s -m 2 -o /dev/null "$base/" && break; sleep 0.25; done
check "a token is required" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$base/api/status")" 401
check "nmap is installed" "$(api "$base/api/nmap" | tr -d '[:space:]')" true
check "settings can be saved" "$(api "$base/api/config" | api -X PUT --data-binary @- -o /dev/null -w '%{http_code}' "$base/api/config")" 200
check "the sample opens" "$(api -d '{}' -o /dev/null -w '%{http_code}' "$base/api/demo")" 200
check "notes can be saved" "$(api -X PUT -d '{"node":"ip:192.0.2.10","text":"smoke"}' -o /dev/null -w '%{http_code}' "$base/api/notes")" 200
check "Chromium prints a PDF" "$(api "$base/api/export/pdf?target=acme-demo.example" | head -c 5)" "%PDF-"
exit $bad
