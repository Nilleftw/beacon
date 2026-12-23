UV ?= .venv/bin/uv
PYTHON ?= python3
LIVE_LIMIT ?= 50
WEB_PORT ?= 8000

.PHONY: bootstrap dev dev-csaf demo cisco-firewall-demo work-demo local-demo local-demo-live lan-demo lan-demo-live test test-pytest e2e lint ui-review-check typecheck build start web-build legacy-build web-check demo-web legacy-demo integration restore-drill live-integration migrate smoke
bootstrap:
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install --disable-pip-version-check uv==0.13.10
	$(UV) sync --locked
	tools/pnpm.sh --dir frontend install --frozen-lockfile
	tools/pnpm.sh --dir web install --frozen-lockfile
dev:
	$(PYTHON) -m fortiwatch normalize tests/fixtures/official/fg-ir-24-535.json
dev-csaf:
	$(PYTHON) -m fortiwatch csaf tests/fixtures/live-source/fg-ir-24-535.csaf.json --source-url https://filestore.fortinet.com/fortiguard/psirt/csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json
test:
	$(UV) run --no-sync python -m pytest -q
test-pytest: test
e2e:
	tools/pnpm.sh --dir frontend e2e
lint:
	$(UV) run --no-sync ruff check fortiwatch tests tools migrations
	tools/pnpm.sh --dir frontend lint
	$(MAKE) ui-review-check
ui-review-check:
	$(PYTHON) tools/ui_review_coverage.py
typecheck:
	$(UV) run --no-sync mypy
	tools/pnpm.sh --dir frontend typecheck
build: web-build
	$(PYTHON) -m compileall -q fortiwatch tools tests
web-build:
	tools/pnpm.sh --dir web build
legacy-build:
	tools/pnpm.sh --dir frontend build
web-check: web-build
	tools/pnpm.sh --dir web test:browser
start:
	BEACON_WEB_VARIANT=web .venv/bin/python -m uvicorn fortiwatch.web_app:create_app --factory --no-proxy-headers --host 127.0.0.1 --port $(WEB_PORT)
demo-web:
	$(UV) run --no-sync python -m tools.run_local_demo --loopback
integration:
	$(UV) run --no-sync python -m tools.run_integration
restore-drill:
	$(UV) run --no-sync python -m tools.run_integration --restore-drill
demo:
	$(UV) run --no-sync python -m tools.run_integration --demo
cisco-firewall-demo:
	$(UV) run --no-sync python -m tools.run_integration --demo --cisco-firewall-demo
work-demo:
	$(UV) run --no-sync python -m tools.run_integration --local-demo --work-demo
local-demo:
	$(UV) run --no-sync python -m tools.run_integration --local-demo
local-demo-live:
	$(UV) run --no-sync python -m tools.run_integration --local-demo --live-limit $(LIVE_LIMIT)
lan-demo:
	$(UV) run --no-sync python -m tools.run_integration --lan-demo
lan-demo-live:
	$(UV) run --no-sync python -m tools.run_integration --lan-demo --live-limit $(LIVE_LIMIT)
source-store:
	$(UV) run --no-sync python -m tools.run_persistent_fortinet_source start
source-store-once:
	$(UV) run --no-sync python -m tools.run_persistent_fortinet_source once
source-store-stop:
	$(UV) run --no-sync python -m tools.run_persistent_fortinet_source stop
legacy-demo:
	$(UV) run --no-sync python -m tools.run_local_demo --ui legacy
live-integration:
	$(UV) run --no-sync python -m tools.run_integration --live-limit 3
migrate:
	$(UV) run --no-sync python -m alembic upgrade head
smoke:
	$(PYTHON) tools/probe_sources.py
