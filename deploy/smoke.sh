#!/usr/bin/env bash
# Only a unique temporary Compose project and synthetic data; never reads .env.
set -euo pipefail
export BEACON_LOCAL_SESSION_MINUTES=90
export COMPOSE_PROFILES=
cd "$(dirname "$0")/.."
umask 077
project="beacon-compose-check-$$"
image="beacon:${project}"
temp=$(mktemp -d)
engine=(docker)
compose=(docker compose)
if [[ "${COMPOSE_CHECK_ENGINE:-docker}" == podman ]]; then
  engine=(podman)
  compose=(".venv/bin/podman-compose")
  image="localhost/${image}"
fi
dc() {
  "${compose[@]}" --env-file "$temp/env" -p "$project" -f compose.yaml -f compose.offline.yaml "$@"
}
clean() {
  if grep -q '^BEACON_IMAGE=' "$temp/env" 2>/dev/null; then
    dc --profile enable-public-advisories down --volumes > "$temp/cleanup" 2>&1 || cat "$temp/cleanup" >&2
  fi
  "${engine[@]}" image rm "$image" >/dev/null 2>&1 || true
  rm -rf -- "$temp"
}
trap clean EXIT
address=${COMPOSE_CHECK_LAN:-127.0.0.1}
port=$(python3 -c 'import socket, sys; s=socket.socket(); s.bind((sys.argv[1],0)); print(s.getsockname()[1])' "$address")
origin="https://$address:$port"
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$temp/password"
install_args=(--port "$port")
if [[ "$address" != 127.0.0.1 ]]; then install_args+=(--lan "$address"); fi
if ! {
  cat "$temp/password" "$temp/password" |
    COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$PWD/compose.yaml:$PWD/compose.offline.yaml" BEACON_INSTALL_ENV_FILE="$temp/env" BEACON_IMAGE="$image" \
      BEACON_CONTAINER_ENGINE="${engine[0]}" PODMAN_COMPOSE_PROVIDER="$PWD/.venv/bin/podman-compose" \
      deploy/start.sh "${install_args[@]}"
}; then
  dc logs db setup web evaluator >&2 || true
  exit 1
fi
container_id() {
  "${engine[@]}" ps -aq --filter "label=com.docker.compose.project=$project" \
    --filter "label=com.docker.compose.service=$1"
}
db_container=$(container_id db)
web_container=$(container_id web)
setup_container=$(container_id setup)
test -n "$db_container" && test -n "$web_container"
for service in fortinet cisco kev fortios-catalog fortinet-lifecycle fortinet-history checker checker-plan cvelist vendor-catalog; do
  test -z "$(container_id "$service")"
done
if [[ -n $("${engine[@]}" port "$db_container") ]]; then
  printf '%s\n' 'Unexpected published database port' >&2
  exit 1
fi
test "$("${engine[@]}" port "$web_container" 8443/tcp)" = "$address:$port"
for attempt in {1..60}; do
  if dc exec -T web cat /run/beacon/tls/server.crt > "$temp/cert" 2>/dev/null \
     && curl -fsS --cacert "$temp/cert" --max-time 2 "$origin/health/ready" > /dev/null 2>&1; then
    break
  fi
  state=$("${engine[@]}" inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$setup_container")
  if [[ "$state" == exited* && "$state" != "exited 0" ]]; then
    "${engine[@]}" logs "$setup_container" >&2
    exit 1
  fi
  sleep 2
done
if ! curl -fsS --cacert "$temp/cert" --max-time 4 "$origin/health/ready"; then
  dc logs db setup web evaluator >&2
  exit 1
fi
dc exec -T web python -m tools.compose_service checker-status | grep -F "off or unconfigured"
dc exec -T evaluator python -c 'import os; assert "BEACON_RUNTIME_OWNER_DB_PASSWORD" not in os.environ'
dc exec -T web python -c 'import os; assert "BEACON_RUNTIME_OWNER_DB_PASSWORD" not in os.environ'
dc exec -T web python -c 'import os; assert os.environ["BEACON_RUNTIME_FORTINET_HISTORY_ENABLED"] == "0"'
# Explicit isolated fixture runs: demonstrate discovery, then resume from the
# persisted archive in a new container. No real vendor endpoint is contacted.
for phase in discovery resume; do
  dc --profile enable-public-advisories run --rm --no-deps -T fortinet-history python -c '
import sys
from datetime import date
from pathlib import Path
from sqlalchemy import create_engine
from beacon.fortinet_history_checkpoint import sync_historical_catalog
from beacon.source_health import record_fortinet_history
from tools.compose_service import SOURCE, SOURCE_DIR, db_url, secret
catalog = (b"<select id=\"product_filter\"><option selected value=\"FortiOS\">FortiOS</option></select>"
           b"<p>Total: <b>1</b></p>"
           b"<section class=\"table-body\"><b>FG-IR-24-999 Synthetic advisory</b></section>")
def fetch(url, kind):
    if kind == "catalog":
        assert sys.argv[1] == "discovery"
        return catalog
    assert kind == "detail" and sys.argv[1] == "resume" and url.endswith("FG-IR-24-999")
    return b"<table><tr><td>IR Number</td><td>FG-IR-24-999</td></tr></table>"
engine = create_engine(db_url(SOURCE, secret("BEACON_RUNTIME_SOURCE_DB_PASSWORD")))
try:
    result = sync_historical_catalog(
        engine, Path(SOURCE_DIR) / "fortinet-history", 1, fetch, cutoff=date(2024, 1, 1),
    )
    expected = {"PENDING": 1} if sys.argv[1] == "discovery" else {"NO_CSAF_LINK": 1}
    assert result["outcomes"] == expected
    assert result["complete"] == (sys.argv[1] == "resume")
    record_fortinet_history(engine, result, 1)
finally:
    engine.dispose()
' "$phase"
done
# A real import through the restricted source role, without sending a network request.
dc --profile enable-public-advisories run --rm --no-deps -T fortinet python -c '
import sys
from sqlalchemy import create_engine
from beacon.importer import import_cvrf
from tools.compose_service import SOURCE, db_url, secret
engine = create_engine(db_url(SOURCE, secret("BEACON_RUNTIME_SOURCE_DB_PASSWORD")))
try:
    result = import_cvrf(engine, sys.stdin.buffer.read(), "https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-21-165")
    assert result["new_revision"] is True
finally:
    engine.dispose()
' < tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml
python3 - "$origin" "$temp" <<'PY'
import http.cookiejar
import json
import ssl
import sys
from pathlib import Path
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener

origin, directory = sys.argv[1:]
temp = Path(directory)
jar = http.cookiejar.CookieJar()
tls = ssl.create_default_context(cafile=str(temp / "cert"))
opener = build_opener(HTTPSHandler(context=tls), HTTPCookieProcessor(jar))

def call(path, payload=None):
    headers = {"Origin": origin}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        csrf = next((cookie.value for cookie in jar if cookie.name == "__Host-beacon-csrf"), None)
        if csrf:
            headers["X-CSRF-Token"] = csrf
    request = Request(origin + path, json.dumps(payload).encode() if payload is not None else None, headers)
    with opener.open(request, timeout=5) as response:
        if path == "/auth/local/login":
            cookies = response.headers.get_all("Set-Cookie")
            assert len(cookies) == 2 and all("Max-Age=5400;" in c for c in cookies)
        return response.status, response.read()

assert b"<title>Beacon</title>" in call("/")[1]
assert json.loads(call("/auth/session")[1])["authenticated"] is False
assert call("/auth/local/login", {
    "username": "operator", "password": (temp / "password").read_text().strip(),
})[0] == 204
assert json.loads(call("/auth/session")[1])["can_manage_accounts"] is True
assert not json.loads(call("/api/assets")[1])["items"]
assert call("/auth/local/activity", {})[0] == 204
site = json.loads(call("/api/sites", {"name": "Compose smoke test"})[1])["id"]
assert call("/api/assets", {
    "site_id": site, "hostname": "fixture.example.test", "vendor": "fortinet",
    "product": "fortimanager", "version": "7.0.2", "model": "FortiManager VM",
})[0] == 201
PY
query() { dc exec -T db psql -U beacon_owner -d "$1" -v ON_ERROR_STOP=1 -Atc "$2"; }
for attempt in {1..30}; do
  completed=$(query beacon "SELECT count(*) FROM evaluation_jobs WHERE status = 'DONE'")
  if [[ "$completed" -gt 0 ]]; then break; fi
  sleep 2
done
test "$completed" -gt 0
dc run --rm --no-deps -T setup
# Unlike down --volumes, restart leaves the same database and account intact.
dc restart db
for attempt in {1..30}; do
  if curl -fsS --cacert "$temp/cert" --max-time 2 "$origin/health/ready" >/dev/null 2>&1; then break; fi
  sleep 2
done
test "$(query beacon "SELECT count(*) FROM assets WHERE hostname = 'fixture.example.test'")" = 1
dc exec -T db pg_dump -U beacon_owner -Fc beacon > "$temp/backup"
dc exec -T db createdb -U beacon_owner beacon_restored
dc exec -T db pg_restore -U beacon_owner -d beacon_restored --exit-on-error < "$temp/backup"
test "$(query beacon_restored "SELECT count(*) FROM assets WHERE hostname = 'fixture.example.test'")" = 1
test "$(query beacon_restored "SELECT count(*) FROM pg_class WHERE relname = 'assets' AND relforcerowsecurity")" = 1
test "$(query beacon_restored "SELECT count(*) FROM msp_grants WHERE role = 'admin'")" = 1
test "$(query beacon_restored "SELECT count(*) FROM evaluation_jobs WHERE status = 'DONE'")" = "$completed"
printf '\nCompose startup, authentication, inventory, source import, evaluation, restart and restore passed.\n'
