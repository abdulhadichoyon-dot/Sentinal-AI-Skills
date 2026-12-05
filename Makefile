test:
	python -m pytest -q

validate:
	python -m sentinel_core.cli validate-package .

compile:
	python -m compileall -q sentinel_core tests
