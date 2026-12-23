# record_coverage is a meta-tool handled directly by the orchestrator.
# Agents call it to mark what attack categories have been attempted against
# a surface, so the next agent (or turn) can see untested vectors at a glance.

TOOL_DEFINITION = {
    "name": "record_coverage",
    "description": (
        "Mark an attack category as tested against a surface. This builds the coverage "
        "frontier — a map of what has been tried per surface so agents don't repeat work "
        "and can quickly identify untested vectors.\n\n"
        "Standard categories: auth_test, default_creds, injection, sqli, xss, ssrf, ssti, "
        "lfi, rfi, upload, fuzz, dir_enum, param_enum, subdomain_enum, config_audit, "
        "version_check, exploit, privesc, lateral, password_spray, kerberoast, asreproast, "
        "share_enum, null_session, certificate, dns_enum, snmp_enum.\n\n"
        "Use free-form categories when none of the above fits — the engine deduplicates "
        "on (surface_id, category, tool)."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "surface_id": {
                "type": "string",
                "description": "The surface being tested (from register_surface / engagement state).",
            },
            "category": {
                "type": "string",
                "description": "Attack category tested (see description for standard values).",
            },
            "tool": {
                "type": "string",
                "description": "Tool used for the test.",
            },
            "result": {
                "type": "string",
                "enum": ["attempted", "found", "negative"],
                "description": "attempted=ran the test; found=discovered something actionable; negative=confirmed not vulnerable.",
            },
            "detail": {
                "type": "string",
                "description": "One-line summary of the result.",
            },
        },
        "required": ["surface_id", "category"],
    },
}
