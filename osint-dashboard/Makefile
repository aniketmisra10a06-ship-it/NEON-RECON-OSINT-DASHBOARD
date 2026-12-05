.PHONY: install run dev demo test lint fix check docker clean

install:  ## create a venv and install dev dependencies
	python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt

run:  ## start the dashboard on http://127.0.0.1:8000
	python3 -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000

dev:  ## start with auto-reload
	python3 -m uvicorn app.main:create_app --factory --reload --host 127.0.0.1 --port 8000

demo:  ## load fictional demo data into the database
	python3 -m app.demo

test:
	python3 -m pytest

lint:
	ruff check app tests

fix:
	ruff check --fix app tests

check: lint test  ## what CI runs

docker:
	docker compose up --build

clean:
	rm -rf .pytest_cache .ruff_cache **/__pycache__ data/*.db data/*.db-*
