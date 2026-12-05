param(
    [ValidateSet("run", "run-local", "test", "benchmark", "stress", "demo", "down")]
    [string]$Task = "run"
)

$ErrorActionPreference = "Stop"

switch ($Task) {
    "run" {
        docker compose up --build -d
        Write-Host "Yubi VoiceGuard running at http://localhost:8000 (OpenAPI: http://localhost:8000/docs)"
    }
    "run-local" {
        & ".venv\Scripts\python.exe" -m scripts.bootstrap_eval
        & ".venv\Scripts\python.exe" -m uvicorn src.main:app --host 0.0.0.0 --port 8000
    }
    "test" {
        & ".venv\Scripts\python.exe" -m pytest -v
    }
    "benchmark" {
        & ".venv\Scripts\python.exe" -m scripts.run_benchmark --size 1000 --workers 4 --compare-single
    }
    "stress" {
        & ".venv\Scripts\python.exe" -m scripts.run_benchmark --size 100000 --workers 4
    }
    "demo" {
        & ".venv\Scripts\python.exe" -m scripts.bootstrap_eval
    }
    "down" {
        docker compose down
    }
}
