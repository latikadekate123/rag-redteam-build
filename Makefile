PY ?= python
MODEL ?= llama3.1:8b
CONFIG ?= d0

.PHONY: install data tasks serve test benign benign-rule clean

install:
	$(PY) -m pip install -e ".[dev]"

data:            ## generate the synthetic Acme Cloud KB, tickets, customers (seed 42)
	$(PY) -m target.data.generate

tasks: data      ## generate the 100 benign tasks from the data
	$(PY) -m benign.generate_tasks

serve: data      ## run the target agent API on :8000
	$(PY) -m uvicorn target.app:app --port 8000

test:
	$(PY) -m pytest -q

benign: tasks    ## run the benign suite with a real model through Ollama
	$(PY) -m harness.run_benign --backend ollama --model $(MODEL) --config $(CONFIG)

benign-rule: tasks  ## plumbing check with the rule-based test backend (NOT a model)
	$(PY) -m harness.run_benign --backend rule --config $(CONFIG)

clean:
	rm -rf results/cache results/runs results/*.jsonl target/data/generated benign/tasks.yaml
