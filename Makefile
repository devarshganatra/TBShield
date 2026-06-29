.PHONY: install dev test lint clean baseline attack analyze sanitize help

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## Install tbshield in production mode
	pip install .

dev: ## Install tbshield with all dev + analysis dependencies
	pip install -e ".[all]"

test: ## Run test suite
	pytest tests/ -v --tb=short

lint: ## Run linter
	ruff check tbshield/ tests/ experiments/

clean: ## Remove build artifacts and caches
	rm -rf build/ dist/ *.egg-info .pytest_cache __pycache__
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true

# ─── Experiment Commands ─────────────────────────────────────────────

baseline: ## Run baseline vulnerability scan (requires Ollama running)
	python -m experiments.baseline

attack: ## Run attack evaluation (requires baseline results)
	python -m experiments.attack

analyze: ## Run analysis and generate visualizations
	python -m experiments.analysis

# ─── TBShield Pipeline ───────────────────────────────────────────────

sanitize: ## Run TBShield sanitization on a target file or directory
	python -m tbshield.cli sanitize $(TARGET)

scan: ## Scan code for deceptive comments without modifying
	python -m tbshield.cli scan $(TARGET)
