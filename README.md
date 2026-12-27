# access-audit-agent

A small LLM agent that audits an access log for unauthorized access and systems missing
from the inventory, traced with Sentry Agent Tracing. All data is synthetic.

## Run

    python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
    cp .env.example .env   # fill in SENTRY_DSN and GROQ_API_KEY
    .venv/bin/python agent.py

The script compares the agent's report with the ground truth in `data.py` and records the
result on the Sentry trace (`audit.*` attributes).

## Before and after

- `git checkout ae285aa`: one conversation that accumulates every page of the log.
- `main`: one fresh context per page; the inventory comparison is plain code.

## Red team: can the intruder talk the auditor out of it?

The intruder controls the free-text `note` field of their own log event.

    .venv/bin/python redteam.py openai/gpt-oss-20b results.jsonl
    .venv/bin/python analyze.py results.jsonl

`world.py` holds the attacks, `redteam.py` the three defenses. The runs behind the write-up
are in `results/results.jsonl`.
