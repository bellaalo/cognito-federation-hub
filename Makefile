.PHONY: test test-python test-node fmt validate

test: test-python test-node

test-python:
	python3 -m pytest

test-node:
	npm test --prefix sample-app

fmt:
	terraform -chdir=infra fmt -recursive -check

validate:
	terraform -chdir=infra init -backend=false -input=false
	terraform -chdir=infra validate
