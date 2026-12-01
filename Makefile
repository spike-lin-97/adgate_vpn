.PHONY: venv test run

venv:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements-dev.txt

test:
	.venv/bin/pytest -q

run:
	.venv/bin/python -m adgate
