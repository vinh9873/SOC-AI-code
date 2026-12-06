.PHONY: lint test policy-test parsers-test eval lab-up lab-down package system-up system-down all

lint:
	ruff check libs services eval
	mypy libs services
	$(OPA) fmt --diff policy
	$(OPA) check --strict policy

test:
	pytest services libs

policy-test:
	$(OPA) test policy/ tests/policy/ -v --coverage

parsers-test:
	docker compose --profile pipeline -f deploy/docker-compose.lab.yml run --rm --no-deps --entrypoint vector vector test /etc/vector/vector.yaml

eval:
	python eval/run_eval.py

lab-up:
	docker compose --env-file .env --profile pipeline -f deploy/docker-compose.lab.yml up -d

lab-down:
	docker compose --env-file .env --profile pipeline -f deploy/docker-compose.lab.yml down

package:
	powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/package.ps1

system-up:
	powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/system-up.ps1

system-down:
	powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/system-down.ps1

all: lint test policy-test eval

OPA ?= opa
