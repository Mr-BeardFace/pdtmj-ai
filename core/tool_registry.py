from typing import Dict, Callable, Any, List


# Tools always included regardless of contextual filtering — the primitives
# every exploitation/assessment path may need (scripting, files, networking).
_CORE_TOOLS = {
    "run_script", "local_exec", "read_file", "write_file", "nc", "telnet",
    "http_request", "nmap_scan", "oob_listener", "web_exec", "ssh_exec",
    "ssh_keygen", "port_forward", "searchsploit", "pip_install", "apt_install",
    "web_search", "fetch_url", "hosts_entry",
}

# Service-type → tool domain tags. Used by get_contextual to match the active
# surface's service against tool tags so the schema sent to the LLM is focused.
SERVICE_DOMAIN_MAP: Dict[str, List[str]] = {
    "http":     ["web", "injection"],
    "https":    ["web", "injection"],
    "http-alt": ["web", "injection"],
    "ssl/http": ["web", "injection"],
    "smb":      ["smb", "ad", "network"],
    "microsoft-ds": ["smb", "ad", "network"],
    "ldap":     ["ad", "network"],
    "ldaps":    ["ad", "network"],
    "kerberos": ["ad", "crypto"],
    "kerberos-sec": ["ad", "crypto"],
    "mssql":    ["database"],
    "ms-sql-s": ["database"],
    "mysql":    ["database"],
    "postgresql": ["database"],
    "mongodb":  ["database"],
    "redis":    ["database"],
    "ftp":      ["network", "file"],
    "ssh":      ["network"],
    "rdp":      ["network"],
    "snmp":     ["network"],
    "nfs":      ["network", "file"],
    "active-directory": ["ad", "smb", "crypto", "network"],
    "minio":    ["cloud", "web"],
    "s3":       ["cloud", "web"],
}


# Named scope groups. An agent scope entry of "@<group>" expands to this tool
# list, so a common toolset (e.g. the exploit/foothold kit shared by the domain
# specialists) is declared once here instead of copied across agent frontmatter.
_SCOPE_GROUPS: Dict[str, List[str]] = {
    # Turning a vuln into a shell and looting from it: OOB/raw channels,
    # connect-in (ssh / winrm), custom payloads, and offline cracking. Pairs with
    # the `includes: [foothold]` methodology block. Only registered tools.
    "foothold": [
        "oob_listener", "web_exec", "nc", "telnet", "ssh_keygen", "ssh_exec",
        "netexec", "port_forward", "run_script", "local_exec",
        "hashcat_crack", "john", "hash_extract",
        "ysoserial", "searchsploit",
    ],
}


def expand_scope(scope: List[str]) -> List[str]:
    """Resolve "@group" tokens in a scope list to their tool names, de-duped and
    order-preserving. Non-group entries pass through unchanged."""
    out: List[str] = []
    seen: set = set()
    for entry in scope or []:
        names = _SCOPE_GROUPS.get(entry[1:], []) if isinstance(entry, str) and entry.startswith("@") else [entry]
        for n in names:
            if n not in seen:
                seen.add(n)
                out.append(n)
    return out


class Tool:
    def __init__(self, name: str, description: str, input_schema: dict, func: Callable,
                 tags: List[str] | None = None):
        self.name = name
        self.description = description
        self.input_schema = input_schema
        self.func = func
        self.tags: List[str] = tags or []

    def to_api_format(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }

    def execute(self, **kwargs) -> Any:
        return self.func(**kwargs)


class ToolRegistry:
    def __init__(self):
        self._tools: Dict[str, Tool] = {}

    def register(self, tool: Tool):
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool:
        if name not in self._tools:
            raise KeyError(f"Tool not registered: {name}")
        return self._tools[name]

    def get_by_scope(self, scope: List[str]) -> List[Tool]:
        # "*" in scope → every registered tool (an agent that may need anything).
        if scope and "*" in scope:
            return list(self._tools.values())
        return [self._tools[name] for name in expand_scope(scope) if name in self._tools]

    def get_contextual(self, scope: List[str], context_tags: List[str],
                        max_tools: int = 0) -> List[Tool]:
        """Return scope-matched tools ranked by relevance to `context_tags`.

        When scope contains ``*`` (all tools) and context_tags is non-empty,
        tools whose tags overlap the context are ranked first. ``_CORE_TOOLS``
        are always included. When *max_tools* > 0, the result is capped after
        ranking so the schema stays compact; otherwise all tools are returned.
        Non-``*`` scopes are returned unfiltered (already hand-curated).
        """
        base = self.get_by_scope(scope)
        if not context_tags or "*" not in (scope or []):
            return base

        ctx = set(context_tags)
        core = [t for t in base if t.name in _CORE_TOOLS or not t.tags]
        matched = [t for t in base if t.tags and set(t.tags) & ctx and t.name not in _CORE_TOOLS]
        rest = [t for t in base if t not in core and t not in matched]

        ranked = core + matched + rest
        if max_tools > 0:
            ranked = ranked[:max_tools]
        return ranked

    def list_tools(self) -> List[str]:
        return list(self._tools.keys())
