# record_hypothesis is a meta-tool handled directly by the orchestrator.
# Agents call it to track testable claims — what they think, why, and later
# whether the test confirmed or disproved the hypothesis.

TOOL_DEFINITION = {
    "name": "record_hypothesis",
    "description": (
        "Track a testable hypothesis about the target. Record what you believe, why, "
        "and which surface it targets. When you later test the hypothesis, call again "
        "with action='resolve' to close it — this builds a reasoning chain that persists "
        "across agent handoffs and context compaction.\n"
        "  action='record' (default) — open a new hypothesis.\n"
        "  action='resolve' — close a hypothesis as confirmed/disproven/superseded "
        "(requires hypothesis_id)."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["record", "resolve"],
                "description": "record=open new hypothesis; resolve=close existing one",
            },
            "claim": {
                "type": "string",
                "description": "The testable claim, e.g. 'MSSQL sa account uses default credentials'.",
            },
            "basis": {
                "type": "string",
                "description": "Why you think this — the evidence or reasoning trail.",
            },
            "surface_id": {
                "type": "string",
                "description": "Surface this hypothesis targets (from register_surface).",
            },
            "hypothesis_id": {
                "type": "string",
                "description": "Required for resolve: the id of the hypothesis to close.",
            },
            "status": {
                "type": "string",
                "enum": ["confirmed", "disproven", "superseded"],
                "description": "Required for resolve: the outcome.",
            },
            "outcome": {
                "type": "string",
                "description": "What happened when tested — the evidence for the resolution.",
            },
            "finding_id": {
                "type": "string",
                "description": "If confirmed, the linked finding id.",
            },
        },
        "required": ["claim"],
    },
}
