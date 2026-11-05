PY=.venv/bin/python
export PYTHONPATH=remediation-framework/src
.PHONY: sync drift setup demo test eval lint sast audit sbom up golden
setup:
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements.lock
demo: ; $(PY) -m remediation.demo
test: ; $(PY) -m pytest remediation-framework/tests -q
eval: ; $(PY) -m remediation.evalharness
lint: ; .venv/bin/ruff check remediation-framework/src
sast: ; .venv/bin/bandit -q -r remediation-framework/src -ll
audit: ; .venv/bin/pip-audit -r requirements.lock
sbom: ; .venv/bin/cyclonedx-py requirements requirements.lock --of JSON -o sbom.cdx.json
golden: ; $(PY) scripts/build_golden.py
up: ; docker-compose -f docker/docker-compose.yml up --build
sync: ; $(PY) -m remediation sync --source all
drift: ; $(PY) scripts/check_osv_swagger.py
