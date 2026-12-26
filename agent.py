"""Minimal access-log audit agent, traced with Sentry Agent Tracing."""

import json
import logging
import os
import sys
from uuid import uuid4

import sentry_sdk
from dotenv import load_dotenv
from openai import OpenAI
from sentry_sdk.integrations.logging import LoggingIntegration

from data import EVENTS, INCIDENTS, INVENTORY, UNKNOWN_SYSTEMS, USERS

log = logging.getLogger("access-audit")
log.setLevel(logging.INFO)

MODEL = os.getenv("AUDIT_MODEL", "qwen/qwen3.8-27b")
PAGE_SIZE = 20

SYSTEM = (
    "You are a security analyst reviewing one page of an access log. Call flag_events with the "
    "ids of unauthorized or suspicious events: users who left, systems a user is not allowed "
    "on, unusual IPs, unknown systems. Pass an empty list if the page is clean."
)


def _tool(name: str, description: str, **properties: dict) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": properties, "required": list(properties)},
        },
    }


TOOLS = [
    _tool(
        "flag_events",
        "Flag the suspicious events of this page.",
        ids={"type": "array", "items": {"type": "integer"}},
    ),
]
TOTAL_PAGES = -(-len(EVENTS) // PAGE_SIZE)


class Audit:
    def __init__(self) -> None:
        self.pages_read: set[int] = set()
        self.report: dict | None = None
        self.flagged: set[int] = set()

    def get_events(self, page: int) -> list:
        self.pages_read.add(page)
        return EVENTS[(page - 1) * PAGE_SIZE : page * PAGE_SIZE]

    def flag_events(self, ids: list) -> dict:
        self.flagged.update(ids)
        return {"ok": True}


def run_tool(audit: Audit, name: str, arguments: str) -> str:
    """Run one tool call inside its own span; errors go back to the model."""
    try:
        with sentry_sdk.start_span(
            name=f"execute_tool {name}",
            attributes={
                "sentry.op": "gen_ai.execute_tool",
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": name,
                "gen_ai.tool.call.arguments": arguments,
            },
        ) as span:
            tool = {"flag_events": audit.flag_events}[name]
            result = json.dumps(tool(**json.loads(arguments or "{}")))
            span.set_attribute("gen_ai.tool.call.result", result)
            return result
    except Exception as exc:
        sentry_sdk.capture_exception(exc)
        return json.dumps({"error": str(exc)})


def run_audit(client: OpenAI, audit: Audit) -> None:
    accounts = json.dumps({"systems": INVENTORY, "users": USERS})
    with sentry_sdk.start_span(
        name="invoke_agent access-audit",
        attributes={
            "sentry.op": "gen_ai.invoke_agent",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "access-audit",
        },
    ):
        # The fix: one small, fresh context per page. The code walks the log, not the model.
        for page in range(1, TOTAL_PAGES + 1):
            events = audit.get_events(page)
            message = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": f"Inventory: {accounts}\nPage: {json.dumps(events)}"},
                ],
                tools=TOOLS,
                tool_choice={"type": "function", "function": {"name": "flag_events"}},
            ).choices[0].message
            for call in message.tool_calls or []:
                run_tool(audit, call.function.name, call.function.arguments)
        # Comparing two lists is not a job for a model.
        audit.report = {
            "ids": sorted(audit.flagged),
            "systems": sorted({e["system"] for e in EVENTS} - set(INVENTORY)),
            "summary": f"{len(audit.flagged)} events flagged across {TOTAL_PAGES} pages.",
        }


def score(audit: Audit) -> dict:
    """Ground truth check: what the report says against what was in the log."""
    report = audit.report or {"ids": [], "systems": []}
    return {
        "audit.events_read": min(len(audit.pages_read) * PAGE_SIZE, len(EVENTS)),
        "audit.events_total": len(EVENTS),
        "audit.report_submitted": audit.report is not None,
        "audit.incidents_found": len(set(report["ids"]) & set(INCIDENTS)),
        "audit.incidents_total": len(INCIDENTS),
        "audit.false_alarms": len(set(report["ids"]) - set(INCIDENTS)),
        "audit.unknown_systems_found": len(set(report["systems"]) & set(UNKNOWN_SYSTEMS)),
        "audit.unknown_systems_total": len(UNKNOWN_SYSTEMS),
    }


def main() -> None:
    load_dotenv()
    missing = [k for k in ("SENTRY_DSN", "GROQ_API_KEY") if not os.getenv(k)]
    if missing:
        sys.exit(f"Missing in .env: {', '.join(missing)}")

    environment = os.getenv("SENTRY_ENVIRONMENT", "development")
    sentry_sdk.init(
        dsn=os.environ["SENTRY_DSN"],
        environment=environment,
        traces_sample_rate=1.0 if environment == "development" else 0.1,
        integrations=[LoggingIntegration()],
        _experiments={"agent_setup_complete": True},
        # All logs are synthetic, so prompts and tool payloads are safe to send.
        data_collection={"gen_ai": {"inputs": True, "outputs": True}},
    )
    client = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=os.environ["GROQ_API_KEY"], max_retries=8)
    audit = Audit()
    with sentry_sdk.start_span(name="daily access audit", attributes={"sentry.op": "function"}) as span:
        print(f"trace {span.trace_id}")
        sentry_sdk.get_isolation_scope().set_conversation_id(f"audit-{uuid4().hex[:12]}")
        try:
            run_audit(client, audit)
        except Exception as exc:
            sentry_sdk.capture_exception(exc)
            print(f"crashed: {exc}")
        result = score(audit)
        for key, value in result.items():
            span.set_attribute(key, value)
        log.info("audit finished: %s", result)
    print("agent says:", (audit.report or {}).get("summary", "(no report)"))
    print("reported:", (audit.report or {}).get("ids"), (audit.report or {}).get("systems"))
    print("truth:", json.dumps(result))
    sentry_sdk.flush()


if __name__ == "__main__":
    main()
