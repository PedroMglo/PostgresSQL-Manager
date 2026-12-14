.PHONY: test lint health inventory backup restore-test

test:
	python3 -m unittest discover -s tests -v
lint:
	ruff check src scripts tests
	ruff format --check src scripts tests
health inventory backup restore-test:
	./postgresctl $@ --json
