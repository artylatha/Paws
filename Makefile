# PAWS - common tasks.  `make help`
PY ?= python3
PORT ?= 8080
FLAGS ?=

help:            ## show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

install:         ## install Python deps + Chromium for browser mode
	$(PY) -m pip install -r requirements.txt
	$(PY) -m playwright install chromium

bank:            ## run PasskeyBank (FLAGS=CL-02,AZ-01 to seed weaknesses)
	$(PY) -m passkeybank --port $(PORT) --flags "$(FLAGS)" --show-flags

scan:            ## scan the running PasskeyBank (reports in results/latest)
	$(PY) -m paws scan --target targets/passkeybank.yaml --base-url http://localhost:$(PORT)

scan-browser:    ## same, through the real UI with Chrome's virtual authenticator
	$(PY) -m paws scan --target targets/passkeybank.yaml --base-url http://localhost:$(PORT) --mode browser

test:            ## full test suite (unit + 27-variant ground truth + browser)
	$(PY) -m pytest

test-fast:       ## skip browser-mode tests
	$(PY) -m pytest -m "not browser"

experiment:      ## full experiment: 36 variants x {full, ablations}, 5 reps
	$(PY) -m evaluation.run_experiment --reps 5 --save-reports

score:           ## score the experiment (+ ZAP if results/zap/runs.jsonl exists)
	$(PY) -m evaluation.score --runs results/experiment/runs.jsonl $(if $(wildcard results/zap/runs.jsonl),--runs results/zap/runs.jsonl,)

zap:             ## run the OWASP ZAP baseline (needs Docker)
	$(PY) -m baselines.zap.run_zap_variants --reps 5

transfer:        ## RQ4 transfer study on NotesVault (10 repetitions)
	$(PY) -m evaluation.run_transfer --reps 10

demo:            ## scripted viva demo
	$(PY) scripts/demo.py

.PHONY: help install bank scan scan-browser test test-fast experiment score zap transfer demo
