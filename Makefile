PYTHON ?= python3
.PHONY: venv test run

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -r requirements-dev.txt

test:
	.venv/bin/pytest -q

run:
	.venv/bin/python -m adgate

.PHONY: release
release:
	sh scripts/package_release.sh
