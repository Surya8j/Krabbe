.PHONY: test test-unit test-fast test-cov

# Full suite with coverage (requires DB: docker compose up -d db)
test:
	python -m pytest -v

# Unit tests only — no DB needed, instant feedback
test-unit:
	python -m pytest -v -m "unit"

# Fast subset — unit + API tests, stop on first failure
test-fast:
	python -m pytest -v -m "unit or api" -x

# Coverage report only — opens htmlcov/index.html
test-cov:
	python -m pytest -v --cov=app --cov-branch --cov-report=html:htmlcov
	@echo "Coverage report: htmlcov/index.html"
