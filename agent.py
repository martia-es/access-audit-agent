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
MAX_STEPS = 10

SYSTEM = (
    "You are a security analyst. Audit today's access log for unauthorized access and for "
    "systems missing from the inventory. When you are done, call submit_report."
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
    _tool("get_inventory", "Return the known systems and the user accounts."),
    _tool("get_events", "Return one page of the access log.", page={"type": "integer"}),
    _tool(
        "submit_report",
        "Submit the final audit.",
        suspicious_event_ids={"type": "array", "items": {"type": "integer"}},
        unknown_systems={"type": "array", "items": {"type": "string"}},
        summary={"type": "string"},
    ),
]


class Audit:
    def __init__(self) -> None:
        self.pages_read: set[int] = set()
        self.report: dict | None = None

    def get_inventory(self) -> dict:
        return {"systems": INVENTORY, "users": USERS}

    def get_events(self, page: int) -> dict:
        start = (page - 1) * PAGE_SIZE
        events = EVENTS[start : start + PAGE_SIZE] if page > 0 else []
        if events:
            self.pages_read.add(page)
        total = -(-len(EVENTS) // PAGE_SIZE)
        return {"page": page, "total_pages": total, "events": events}

    def submit_report(self, suspicious_event_ids: list, unknown_systems: list, summary: str) -> dict:
        self.report = {"ids": suspicious_event_ids, "systems": unknown_systems, "summary": summary}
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
            tool = {t["function"]["name"]: getattr(audit, t["function"]["name"]) for t in TOOLS}[name]
            result = json.dumps(tool(**json.loads(arguments or "{}")))
            span.set_attribute("gen_ai.tool.call.result", result)
            return result
    except Exception as exc:
        sentry_sdk.capture_exception(exc)
        return json.dumps({"error": str(exc)})


def run_audit(client: OpenAI, audit: Audit) -> None:
    messages: list = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": "Audit today's access log."},
    ]
    with sentry_sdk.start_span(
        name="invoke_agent access-audit",
        attributes={
            "sentry.op": "gen_ai.invoke_agent",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "access-audit",
        },
    ):
        for _ in range(MAX_STEPS):
            message = client.chat.completions.create(
                model=MODEL, messages=messages, tools=TOOLS
            ).choices[0].message
            if not message.tool_calls:
                return
            messages.append(message.model_dump(exclude_none=True, include={"role", "content", "tool_calls"}))
            for call in message.tool_calls:
                output = run_tool(audit, call.function.name, call.function.arguments)
                messages.append({"role": "tool", "tool_call_id": call.id, "content": output})
            if audit.report:
                return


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
    client = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=os.environ["GROQ_API_KEY"])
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
