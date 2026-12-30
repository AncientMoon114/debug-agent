# 项目四：基于 LLM Agent 的代码漏洞检测
ifeq ($(OS),Windows_NT)
BASE_PY ?= python
VENV_PY := .venv/Scripts/python.exe
else
BASE_PY ?= python3
VENV_PY := .venv/bin/python
endif
PYTHON := $(if $(wildcard $(VENV_PY)),$(VENV_PY),$(BASE_PY))
SPLIT ?= val
EVAL_DIR ?= teacher_eval/vuln-agent-eval-student
EVAL_MODE ?= auto

.PHONY: setup test eval ablation clean

setup:
	$(BASE_PY) -m venv .venv
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -r requirements.txt
	$(VENV_PY) -m pip install -e . --no-deps --no-build-isolation
	@echo "setup 完成：复制 .env.example 为 .env 并填入 ECNU_API_KEY 后再执行 make eval"

test:
	$(PYTHON) -m pytest --cov=audit_agent --cov-report=term-missing --cov-report=html:reports/coverage_html

eval:
	$(PYTHON) scripts/run_official_eval.py --split $(SPLIT) --mode $(EVAL_MODE) --eval-dir "$(EVAL_DIR)"

ablation:
	$(PYTHON) scripts/run_ablation.py --eval-dir "$(EVAL_DIR)" --step baseline

clean:
	rm -rf artifacts .pytest_cache .coverage reports/coverage_html
