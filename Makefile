.PHONY: run run-local test benchmark stress demo down lint

PYTHON := .venv/bin/python
ifeq ($(OS),Windows_NT)
	PYTHON := .venv/Scripts/python.exe
endif

run:
	docker compose up --build -d
	@echo "Waiting for service readiness at http://localhost:8000/ready ..."
	@sleep 5
	@echo "Dashboard & API available at http://localhost:8000 (Swagger: http://localhost:8000/docs)"

run-local:
	$(PYTHON) -m scripts.bootstrap_eval
	$(PYTHON) -m uvicorn src.main:app --host 0.0.0.0 --port 8000

test:
	$(PYTHON) -m pytest -v

benchmark:
	$(PYTHON) -m scripts.run_benchmark --size 1000 --workers 4 --compare-single

stress:
	$(PYTHON) -m scripts.run_benchmark --size 100000 --workers 4

demo:
	$(PYTHON) -m scripts.bootstrap_eval

down:
	docker compose down

lint:
	$(PYTHON) -m ruff check src datasets benchmarks scripts tests
