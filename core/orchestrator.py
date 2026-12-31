import json
import logging
import queue
import re
import shlex
from core.timeutil import now_local
from pathlib import Path
from typing import Callable, Optional

from rich.console import Console
from rich.panel import Panel

from core.models import EngagementRun, Finding, ToolCall, CvssScores
from core.agent_loader import AgentDefinition
from core.tool_registry import ToolRegistry
from core.llm_client import LLMClient, APIAuthError, APIAccountLimitError, ModelRefusalError
from core.pricing import estimate_cost
from core.engagement_state import EngagementState, _is_loopback_host
from core.engagement_store import safe_store_call
from core.artifacts import ArtifactStore
from core.jobs import JobManager, Job
from core.proc import ProcessRegistry, bind as proc_bind
from core.paths import ARTIFACTS_DIR, artifacts_dir
from core.utils import mask_secret, redact_command
from tools.annotate_finding import TOOL_DEFINITION as ANNOTATE_DEF
from tools.queue_followup import TOOL_DEFINITION as FOLLOWUP_DEF
from tools.record_plan import TOOL_DEFINITION as RECORD_PLAN_DEF
from tools.register_surface import TOOL_DEFINITION as REGISTER_SURFACE_DEF
from tools.record_identity import TOOL_DEFINITION as RECORD_IDENTITY_DEF
from tools.merge_identity import TOOL_DEFINITION as MERGE_IDENTITY_DEF
from tools.record_credential import TOOL_DEFINITION as RECORD_CRED_DEF  # legacy alias
from tools.record_service import TOOL_DEFINITION as RECORD_SERVICE_DEF
from tools.record_fact import TOOL_DEFINITION as RECORD_FACT_DEF
from tools.write_report import TOOL_DEFINITION as WRITE_REPORT_DEF
from tools.grep_artifact import TOOL_DEFINITION as GREP_ARTIFACT_DEF
from tools.read_artifact import TOOL_DEFINITION as READ_ARTIFACT_DEF
from tools.check_jobs import TOOL_DEFINITION as CHECK_JOBS_DEF
from tools.wait import TOOL_DEFINITION as WAIT_DEF, wait as _wait_fn
from tools.record_flag import TOOL_DEFINITION as RECORD_FLAG_DEF
from tools.conclude_engagement import TOOL_DEFINITION as CONCLUDE_DEF
from tools.record_achievement import TOOL_DEFINITION as RECORD_ACHIEVEMENT_DEF
from tools.start_listener import TOOL_DEFINITION as START_LISTENER_DEF
from tools.shell_exec import TOOL_DEFINITION as SHELL_EXEC_DEF
from tools.list_shells import TOOL_DEFINITION as LIST_SHELLS_DEF
from tools.list_scripts import TOOL_DEFINITION as LIST_SCRIPTS_DEF
from tools.record_persistence import TOOL_DEFINITION as RECORD_PERSIST_DEF
from tools.load_playbook import TOOL_DEFINITION as LOAD_PLAYBOOK_DEF, load_playbook as _load_playbook_fn
from tools.record_ioc import TOOL_DEFINITION as RECORD_IOC_DEF
from tools.record_hypothesis import TOOL_DEFINITION as RECORD_HYPOTHESIS_DEF
from tools.record_coverage import TOOL_DEFINITION as RECORD_COVERAGE_DEF
from core.shells import ShellManager

console = Console()

SEV_COLOR = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "blue",
    "info":     "dim",
}

# These tools are intercepted before reaching the registry
_INTERCEPTED = {"annotate_finding", "queue_followup", "record_plan", "register_surface",
                "record_identity", "merge_identity", "record_credential",
                "record_service", "record_fact", "record_flag", "record_ioc",
                "record_hypothesis", "record_coverage",
                "conclude_engagement", "record_achievement", "grep_artifact", "read_artifact", "check_jobs", "list_scripts",
                "start_listener", "shell_exec", "list_shells", "record_persistence", "wait",
                "load_playbook", "write_report"}

# Tools whose call represents a credential auth attempt (for the auth ledger).
_AUTH_TOOLS = {"ssh_exec", "netexec", "ftp", "smbclient"}

# Tools that reach a third-party service (web search / page fetch) and therefore must
# never carry engagement specifics off the box. Scrubbed against live state below.
_WEB_TOOLS = {"web_search", "fetch_url"}

# High-impact tools that pause for operator confirmation when tool_gate="gated".
# Criteria: brute-force (account-lockout risk), active exploitation (destructive/noisy),
# coercion/relay (modifies target network state), or arbitrary code execution on target.
_HIGH_IMPACT_TOOLS: frozenset[str] = frozenset({
    "hydra", "kerbrute",                                       # brute force
    "sqlmap_scan", "dalfox",                                   # active web exploitation
    "coercer", "petitpotam", "impacket_ntlmrelay",            # coercion / relay
    "run_script", "web_exec",                                  # arbitrary code on target
    "run_daemon",                                              # persistent offensive services
    "ysoserial",                                               # deserialization payload gen
    "bloodhound_python",                                       # heavy AD recon
})

# Active scanning / enumeration / exploitation tools that take an explicit target
# host and therefore must respect the authorized scope — they are HARD-BLOCKED
# against any target not in scope (a DC's DNS often points at extra IPs/interfaces;
# that does not authorize them). Deliberately excludes web-research tools (external
# targets), and channel/foothold tools (oob_listener, nc, ssh_exec, web_exec,
# port_forward, http_request) which legitimately reference the attacker host.
_SCOPE_GATED_TOOLS = {
    "nmap_scan", "masscan", "netexec", "smbclient", "rpcclient",
    "ldapsearch_query", "snmp_enum", "enum4linux_ng", "kerbrute",
    "nuclei_scan", "gobuster_dir", "ffuf", "dalfox", "sqlmap_scan",
    "iis_shortname", "tls_inspect", "redis_query", "mongosh_query",
    "bloodhound_python", "certipy_ad", "impacket_kerberos",
    "impacket_mssql", "hydra", "ftp", "telnet",
}
# Input keys a gated tool's target may arrive under (first match wins).
_TARGET_KEYS = ("target", "host", "rhost", "ip", "url")

# Usernames generic enough to be normal search terms ("tomcat default creds admin")
# — not treated as a leak. A discovered, non-generic account name still is.
_GENERIC_USERS = {"admin", "administrator", "root", "user", "guest", "test", "sa",
                  "postgres", "mysql", "oracle", "tomcat", "manager", "service",
                  "operator", "anonymous", "ftp", "www-data", "nobody", "system"}

_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f]{1,4}\b")
_INTERNAL_TLD_RE = re.compile(r"\b[\w.-]+\.(?:htb|local|internal|corp|lan|intra|home|test)\b", re.I)

_PROTO_TO_SERVICE = {
    "smb": "AD", "cifs": "AD", "winrm": "AD", "ldap": "AD", "ldaps": "AD",
    "kerberos": "AD", "krb5": "AD", "rdp": "AD", "msrpc": "AD", "ntlm": "AD",
    "ssh": "SSH", "ftp": "FTP", "mssql": "MSSQL", "mysql": "MySQL",
    "postgres": "PostgreSQL", "postgresql": "PostgreSQL",
}

# Signature of confirmed code execution in a tool RESULT — the readback from a
# blind-RCE channel where there is no live shell object to key off. This is only ever
# scanned for output of the command-execution channels below (`_EXEC_CHANNEL_TOOLS`),
# NOT enum tools — so a `host\user` line here is genuinely whoami output, not an
# LDAP/SMB service-account string. A miss only costs a nudge; a false positive would
# nag wrongly, so each alternative is anchored to be near-unmistakable:
#   • Linux `id`:            uid=998(nifi) gid=998(nifi)
#   • Windows whoami /priv:  SeImpersonatePrivilege, SeChangeNotifyPrivilege, …
#   • Windows plain whoami:  a standalone `host\user` line (no drive letter / UNC / spaces)
_EXEC_SIG_RE = re.compile(
    r"uid=\d+\([^)]*\)\s+gid=\d+\(|"               # Linux id(1)
    r"\bSe[A-Z][A-Za-z]+Privilege\b|"             # whoami /priv token
    r"(?im:^[a-z0-9][\w.-]*\\[a-z0-9][\w.$ -]*?[ \t]*$)")  # whoami: host\user line
# Tools that run a command ON the target — the only results worth sniffing for an
# exec signature. Enum/auth tools are excluded so their output can't false-trip it.
_EXEC_CHANNEL_TOOLS = {"web_exec", "oob_listener", "http_request", "ssh_exec",
                       "nc", "telnet", "run_script"}


def _first_json_object(text):
    """Parse the first balanced {...} JSON object in `text`, or None. String-aware brace
    matching (ignores braces inside JSON strings), so an inner ``` fence or a stray brace
    in a value can't cut the object short the way a fence-terminated regex would."""
    if not text or "{" not in text:
        return None
    start = text.index("{")
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None


_LOOPBACK_HINT = (
    "127.0.0.1/localhost is ambiguous — it could be the target's loopback, the pivot's "
    "local forward, or the Kali box. Record this under the FOOTHOLD's real IP and set "
    "bind='loopback' (the service runs on that host, just bound to loopback)."
)


def _as_evidence_dict(val):
    """Normalize model-supplied evidence to a dict. The schema asks for an object, but
    agents sometimes pass a string or list — wrap those so .update() can't blow up."""
    if isinstance(val, dict):
        return val
    if isinstance(val, list):
        if val and all(isinstance(x, dict) for x in val):
            out: dict = {}
            for x in val:
                out.update(x)
            return out
        return {"detail": "\n".join(str(x) for x in val)} if val else {}
    if val in (None, ""):
        return {}
    return {"detail": str(val)}


def _coerce_cvss(c):
    """A CvssScores from a model-supplied cvss dict, or None. Tolerant of nulls /
    non-numeric scores (a JSON null makes float(None) raise), so a sloppy score can't
    drop the whole finding enrichment."""
    if not isinstance(c, dict) or not c:
        return None

    def _num(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
    return CvssScores(
        vector=c.get("vector") or "",
        base_score=_num(c.get("base_score")),
        temporal_score=_num(c.get("temporal_score")),
        environmental_score=_num(c.get("environmental_score")),
    )


def _collect_strings(obj, out: list, budget: list) -> None:
    """Gather raw string values from a tool result (recursively) into `out` until the
    char budget runs out. Used for exec-signature matching — scanning RAW values, not
    a JSON dump, so real backslashes/newlines survive (whoami `host\\user`, line anchors)."""
    if budget[0] <= 0:
        return
    if isinstance(obj, str):
        out.append(obj[:budget[0]])
        budget[0] -= len(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, out, budget)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_strings(v, out, budget)


def _result_shows_exec(result: dict) -> bool:
    """True if a command-channel result contains an unmistakable exec readback."""
    parts: list = []
    _collect_strings(result, parts, [20000])
    return bool(_EXEC_SIG_RE.search("\n".join(parts)))

# Tools that always run as a background job (too long to block a turn, and the
# agent otherwise tends to narrate them as "done" the moment the subprocess is
# launched). Their results are delivered automatically when the job finishes.
_ALWAYS_BACKGROUND = {
    "hashcat_crack",
    "gobuster_dir",
    "ffuf",
    "nuclei_scan",
    "sqlmap_scan",
    "masscan",
    "kerbrute",          # userenum/spray/brute over a wordlist — long runner
    "hydra",             # online password brute/spray — long runner
    "bloodhound_python", # AD collection pass — long runner
    "john",              # offline cracking — long runner (like hashcat_crack)
}

# Long-runner binaries that stall a turn when shelled through local_exec/run_script;
# auto-backgrounded like their dedicated tools. kerbrute is the common offender.
_LONG_RUNNER_BINARIES = {
    "kerbrute", "hashcat", "gobuster", "ffuf", "feroxbuster", "nuclei", "sqlmap",
    "masscan", "hydra", "medusa", "john", "bloodhound-python", "crackmapexec",
}
_SHELL_RUNNER_TOOLS = {"local_exec", "run_script"}


def _shelled_long_runner(name: str, inputs: dict) -> bool:
    # local_exec/run_script invoking a long-runner binary → background it.
    if name not in _SHELL_RUNNER_TOOLS:
        return False
    cmd = inputs.get("command") or inputs.get("script") or ""
    if not isinstance(cmd, str) or not cmd:
        return False
    try:
        toks = shlex.split(cmd)
    except ValueError:
        toks = cmd.split()
    return any(t.rsplit("/", 1)[-1].lower() in _LONG_RUNNER_BINARIES for t in toks)

# Tool output handling. A single string field longer than this is offloaded to a
# text artifact (newlines preserved, so grep_artifact works well). If the whole
# serialized result still exceeds the result threshold, the result itself is
# offloaded. Full output is always kept in the session log, cache, and state —
# only what is handed back to the LLM is trimmed.
_FIELD_OFFLOAD_CHARS  = 3000
_RESULT_OFFLOAD_CHARS = 6000
# read_artifact/grep_artifact slices are returned directly (already line-bounded) and
# only TRUNCATED if pathologically large — never re-offloaded to a new artifact, which
# would loop (the agent asked to read this very slice). Kept in the same ballpark as
# the offload threshold so a single read-back can't dwarf what offloading saved.
_ARTIFACT_VIEW_CAP    = 10000

# ── Context compaction ────────────────────────────────────────────────────────
# When the message array approaches the context window, older turn pairs are
# summarized by a fast LLM call and replaced with a dense summary block.
# Protected content (credentials, findings, flags, operator messages, shell
# notices) is always preserved verbatim alongside the summary.
_COMPACT_BATCH_SIZE      = 6       # turn pairs per summarizer call
_COMPACT_CHARS_PER_TOKEN = 4       # rough char→token estimate
_COMPACT_DEFAULT_WINDOW  = 64_000  # conservative — too-early compaction wastes cents, too-late kills runs

# model substring → context window tokens. Checked in order; first match wins.
# Config override (`context_window` in config.yaml) bypasses this entirely.
_COMPACT_CONTEXT_WINDOWS = {
    # Anthropic
    "opus":           200_000,
    "sonnet":         200_000,
    "haiku":          200_000,
    # DeepSeek
    "deepseek":        64_000,
    # Alibaba / Qwen
    "qwen":           128_000,
    # Mistral
    "mistral-large":  128_000,
    "ministral":      128_000,
    "mistral-small":  128_000,
    # Moonshot / Kimi
    "kimi":           128_000,
    # Meta
    "llama":          128_000,
}

_PROTECTED_TOOLS = {
    "annotate_finding", "record_identity", "record_credential", "record_flag", "record_ioc",
    "conclude_engagement",
}

_COMPACT_SYSTEM = (
    "You are summarizing turns from an autonomous penetration test agent run. "
    "Produce a dense, factual summary preserving:\n"
    "- Every identity/credential discovered (username, realm, service, secret type, where found)\n"
    "- Every finding (title, severity, target, evidence snippet)\n"
    "- Every flag captured\n"
    "- Attack path logic: what was tried, what worked, what was ruled out and why\n"
    "- Shell/session state changes (connections, disconnections, session IDs)\n"
    "- Artifact IDs referenced in tool results (so read_artifact/grep_artifact still work)\n\n"
    "Compress: verbose tool output, enumeration lists, error details, chain-of-thought "
    "reasoning that led to dead ends. Keep what matters for the agent's next decision.\n\n"
    "Output format: one dense paragraph per logical phase of work. End with a bullet list "
    "of credentials/findings/flags discovered in this batch (even if none — say 'None')."
)


def _estimate_message_tokens(messages: list, system: str = "") -> int:
    """Rough token estimate from serialized char count."""
    total = len(system)
    for m in messages:
        content = m.get("content", "")
        if isinstance(content, str):
            total += len(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    total += len(json.dumps(block, default=str))
                else:
                    total += len(str(block))
        else:
            total += len(str(content))
    return total // _COMPACT_CHARS_PER_TOKEN


def _context_window_for(model: str) -> int:
    # Operator override wins — they know their model best
    from core.config import get as _cfg
    override = _cfg("context_window")
    if override:
        return int(override)
    m = model.lower()
    for prefix, window in _COMPACT_CONTEXT_WINDOWS.items():
        if prefix in m:
            return window
    return _COMPACT_DEFAULT_WINDOW


def _is_protected_message(message: dict) -> bool:
    """Check if a message contains content that must never be summarized."""
    content = message.get("content", "")
    if isinstance(content, str):
        return "[Operator]:" in content or "Reverse shell connected" in content
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            # Protected tool_use calls
            if block.get("type") == "tool_use" and block.get("name") in _PROTECTED_TOOLS:
                return True
            # Protected tool_result for a protected tool (matched by content heuristic)
            if block.get("type") == "tool_result":
                c = block.get("content", "")
                if isinstance(c, str) and any(k in c for k in ('"recorded"', '"flag"', '"credential"')):
                    return True
            # Operator interrupts and shell notices in text blocks
            if block.get("type") == "text":
                t = block.get("text", "")
                if "[Operator]:" in t or "Reverse shell connected" in t:
                    return True
    return False


def _extract_protected_blocks(messages: list[dict]) -> list[dict]:
    """Extract tool_use/tool_result pairs for protected tools from a batch."""
    protected = []
    for msg in messages:
        content = msg.get("content", "")
        if not isinstance(content, list):
            if isinstance(content, str) and ("[Operator]:" in content or "Reverse shell connected" in content):
                protected.append(msg)
            continue
        kept_blocks = []
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and block.get("name") in _PROTECTED_TOOLS:
                kept_blocks.append(block)
            elif block.get("type") == "tool_result":
                c = block.get("content", "")
                if isinstance(c, str) and any(k in c for k in ('"recorded"', '"flag"', '"credential"')):
                    kept_blocks.append(block)
            elif block.get("type") == "text":
                t = block.get("text", "")
                if "[Operator]:" in t or "Reverse shell connected" in t:
                    kept_blocks.append(block)
        if kept_blocks:
            protected.append({"role": msg["role"], "content": kept_blocks})
    return protected


def _build_batch_text(messages: list[dict]) -> str:
    """Serialize a batch of messages into readable text for the summarizer."""
    lines = []
    for msg in messages:
        role = msg.get("role", "?")
        content = msg.get("content", "")
        if isinstance(content, str):
            lines.append(f"[{role}]: {content[:3000]}")
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type", "")
                if btype == "tool_use":
                    args = json.dumps(block.get("input", {}), default=str)
                    if len(args) > 500:
                        args = args[:500] + "..."
                    lines.append(f"[{role}] tool_call: {block.get('name', '?')}({args})")
                elif btype == "tool_result":
                    c = block.get("content", "")
                    if isinstance(c, str) and len(c) > 1000:
                        c = c[:1000] + "..."
                    lines.append(f"[{role}] tool_result: {c}")
                elif btype == "text":
                    lines.append(f"[{role}]: {block.get('text', '')[:1000]}")
    return "\n".join(lines)

FINDINGS_SCHEMA_INSTRUCTIONS = """

## Annotation

Call `annotate_finding` immediately when you observe something worth tracking — do not wait until the end.

**`verified` means PROVEN, not plausible.** Set `verified=false` for anything you have only *inferred* — most importantly a CVE or vulnerability identified from a **version or banner** (e.g. "Next.js 14.1 → CVE-2025-XXXXX"). A version match is a LEAD, not a confirmed exploitable issue: it says the target *might* be vulnerable, not that it *is*. Keep it `verified=false`, and make the description say so explicitly ("identified by version banner; not yet reproduced"). Only call again with `verified=true` once you have actually reproduced/exploited it with concrete evidence in this engagement. Never mark a version-based or theoretical finding verified — the next agent reads `verified=true` as "confirmed exploitable" and will build on it as fact.
The agent instructions above define what to annotate and when.

**Title rules — keep titles generalized:**
- Name the vulnerability *class*, spelled out — "Insecure Direct Object Reference", not "IDOR"; "Cross-Site Scripting", not "XSS". Expand every acronym.
- Do NOT put specific paths, parameter names, IDs, ports, or file names in the title. "Insecure Direct Object Reference" — not "IDOR on /data/{id} — Unauthenticated PCAP Access". Put those specifics in `description`/`evidence`.
- NEVER put a credential, password, hash, token, or other secret in the title or anywhere in the finding. Record secrets with `record_identity`. In the finding, describe only *what was exposed* ("cleartext FTP credentials recovered from a captured PCAP"), never the value or `user:pass` pair.
- A good title reads as a finding-class heading: "Cleartext Credentials Exposed in Network Capture", "Anonymous FTP Access", "Unauthenticated Database Access".

## Enriching a finding

When you CONFIRM a finding, enrich it in place with another `annotate_finding` call (pass its `finding_id`) — do not save it for the end:
- **`description`:** paragraph prose — overview first, then root cause, exploitability, technical detail. Passive voice, never first person.
- **`impact`:** paragraph prose — what breaks, what an attacker achieves, likelihood of success.
- **`cvss`:** score every finding except pure `type: recon` — full CVSS 3.1 vector + base/temporal/environmental scores. Temporal defaults E:P, RL:O, RC:C; use X for undefined environmental metrics.
- **`remediation`:** condensed bullets, max 5.

Capture the enrichment on the finding itself — the report writer reads these off the findings, so a finding carries its own severity, impact, and fix.

## Closing out

Do NOT write the report narrative — the report writer owns the executive summary and the technical overview and reconstructs the whole story at the end. Your final tool-free message is a short handoff: what you established, the live access channel, and the single best next lead. Keep the evidence on the findings and facts (`annotate_finding`, `record_fact`), not in prose.
"""

_BASE_INSTRUCTIONS_PATH = Path(__file__).parent.parent / "agents" / "base-instructions.md"


# Command-string secret redaction lives in core.utils (redact_command) so the report
# renderer applies the same masking; the alias keeps the local call sites unchanged.
_redact_command = redact_command


def _auth_fields(tool_name: str, inputs: dict):
    """(service, host, port, username, secret) for an auth-bearing tool call, or None."""
    if tool_name == "ssh_exec":
        return ("ssh", inputs.get("host", ""), inputs.get("port", 22),
                inputs.get("username"), inputs.get("password") or inputs.get("key_file") or "")
    if tool_name == "netexec":
        return (inputs.get("protocol", "smb"), inputs.get("target", ""), inputs.get("port"),
                inputs.get("username"), inputs.get("password") or inputs.get("hash") or "")
    if tool_name == "ftp":
        return ("ftp", inputs.get("host", ""), inputs.get("port", 21),
                inputs.get("username"), inputs.get("password") or "")
    if tool_name == "smbclient":
        return ("smb", inputs.get("target", ""), inputs.get("port"),
                inputs.get("username"), inputs.get("password") or "")
    if tool_name == "impacket_mssql":
        return ("mssql", inputs.get("target", ""), inputs.get("port", 1433),
                inputs.get("username"), inputs.get("password") or inputs.get("hash") or "")
    return None


def _auth_result(tool_name: str, result: dict) -> str | None:
    """Classify a tool result as success | fail | error for the auth ledger."""
    if not isinstance(result, dict):
        return None
    err = (result.get("error") or "")
    if tool_name == "ssh_exec":
        if "authentication failed" in err.lower():
            return "fail"
        if "exit_code" in result:
            return "success"
        return None                     # connection error etc. — not an auth verdict
    if tool_name in ("netexec", "impacket_mssql"):
        if result.get("authenticated") is True:
            return "success"
        if result.get("authenticated") is False:
            return "fail"
        return None
    if tool_name in ("ftp", "smbclient"):
        if result.get("connected") is True:
            return "success"
        if "login" in err.lower() or "auth" in err.lower():
            return "fail"
        return None
    return None


def _call_sig(tool_name: str, inputs: dict) -> str:
    """Stable signature for a tool call (name + args) used to detect an agent
    repeating the identical call. The orchestrator-only `background` control flag
    is ignored so a backgrounded repeat still counts as the same call."""
    try:
        scrub = {k: v for k, v in (inputs or {}).items() if k != "background"}
        return f"{tool_name}:{json.dumps(scrub, sort_keys=True, default=str)}"
    except Exception:
        return f"{tool_name}:{inputs!r}"


def _inject_into_last_user_msg(messages: list[dict], text: str) -> None:
    """Merge text into the last user message to preserve role alternation.

    If the last message's content is a list (tool_result blocks), appends a
    text block.  If it's a plain string, concatenates.  If the list is empty
    or the last message isn't a user message, appends a new user message as
    a fallback (shouldn't happen in normal flow).
    """
    if messages and messages[-1].get("role") == "user":
        content = messages[-1]["content"]
        if isinstance(content, list):
            content.append({"type": "text", "text": text})
        else:
            messages[-1]["content"] = str(content) + "\n\n" + text
    else:
        messages.append({"role": "user", "content": text})


_PERSIST_STR_CAP = 4000   # max chars per string field kept in the saved run record


def _cap_for_persist(obj, _depth: int = 0):
    """Trim oversized string values before a tool result is stored on the run
    record. Huge tool outputs (e.g. base64 OOB exfil dumps) otherwise bloat the
    assessment JSON many-fold without adding audit value — the report draws on
    findings/evidence, not raw tool output. Truncation is marked so it's visible."""
    if isinstance(obj, str):
        if len(obj) > _PERSIST_STR_CAP:
            return obj[:_PERSIST_STR_CAP] + f"…[+{len(obj) - _PERSIST_STR_CAP} chars truncated]"
        return obj
    if _depth > 6:
        return obj
    if isinstance(obj, dict):
        return {k: _cap_for_persist(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        capped = [_cap_for_persist(v, _depth + 1) for v in obj[:500]]
        if len(obj) > 500:
            capped.append(f"…[+{len(obj) - 500} more items truncated]")
        return capped
    return obj


def _is_unproductive(name: str, result, error: Optional[str]) -> bool:
    """Did this tool call fail to make progress? Used for the pivot nudge — a run
    of these in a row is the signal an agent is stuck retrying a dead end (the
    near-identical retries the exact-match loop nudge cannot see)."""
    if error:
        return True
    if not isinstance(result, dict):
        return False
    if result.get("error"):
        return True
    ec = result.get("exit_code")
    if ec is not None and ec != 0:
        return True
    return False


_SAFE_FILENAME_RE = re.compile(r'[^A-Za-z0-9_-]')

def _safe_filename_part(s: str) -> str:
    """Sanitise a target/agent string for use in a filename (Windows-safe)."""
    return _SAFE_FILENAME_RE.sub("_", s)


# Per-tool result summary formatters — module-level so lambdas are not
# reinstantiated on every call.
_RESULT_SUMMARY_FNS: dict = {
        "nmap_scan":    lambda r: f"{r.get('host_count', 0)} host(s), "
                                  f"{sum(len(h.get('open_ports', [])) for h in r.get('hosts', []))} open port(s)",
        "masscan":      lambda r: f"{r.get('count', 0)} open port(s) found",
        "gobuster_dir": lambda r: f"{r.get('count', 0)} path(s) found",
        "ffuf":         lambda r: f"{r.get('count', 0)} result(s)",
        "nuclei_scan":  lambda r: f"{r.get('count', 0)} finding(s)",
        "http_request": lambda r: f"HTTP {r.get('status_code', '?')} — {r.get('size_bytes', 0):,} bytes",
        "sqlmap_scan":  lambda r: f"injectable: {'YES' if r.get('injectable') else 'no'}"
                                  + (f"  dbms: {r['dbms']}" if r.get("dbms") else ""),
        "dalfox":       lambda r: f"xss: {'FOUND' if r.get('vulnerable') else 'clean'} ({r.get('count', 0)} poc)",
        "tls_inspect":  lambda r: f"TLS {r.get('protocol_version', '?')} — {len(r.get('issues', []))} issue(s)",
        "oob_listener": lambda r: (f"callback RECEIVED ({r.get('count', 0)})"
                                   if r.get("callback_fired") else r.get("status", "")),
        "ssh_exec":     lambda r: (f"✓ {r.get('output', '')[:80]}"
                                   if r.get("success") else f"✗ auth failed / {r.get('error', '')[:60]}"),
        "netexec":         lambda r: f"authed: {'YES' if r.get('authenticated') else 'no'}"
                                     + (" PWNED" if r.get('pwned') else "")
                                     + f"  shares: {len(r.get('shares', []))}",
        "hydra":           lambda r: f"creds found: {r.get('count', 0)}",
        "enum4linux_ng":   lambda r: f"users: {len(r.get('users', []))}  shares: {len(r.get('shares', []))}  null: {r.get('null_session', False)}",
        "searchsploit":    lambda r: f"{r.get('count', 0)} exploit(s) found",
        "ldapsearch_query":   lambda r: f"{r.get('total', 0)} entries  users: {len(r.get('users', []))}",
        "kerbrute":           lambda r: f"valid: {r.get('count', 0)}",
        "impacket_kerberos":  lambda r: f"{r.get('attack', '?')}: {r.get('count', 0)} hash(es)",
        "bloodhound_python":  lambda r: f"collected: {'yes' if r.get('success') else 'failed'}",
        "certipy_ad":         lambda r: f"{r.get('action', '?')}: {r.get('count', r.get('success', '?'))} template(s)/result",
        "impacket_ntlmrelay": lambda r: f"captures: {r.get('count', 0)}  relay_events: {len(r.get('relay_events', []))}",
        "petitpotam":         lambda r: f"coerced: {'YES' if r.get('coerced') else 'no'}",
        "coercer":            lambda r: f"triggered: {'YES' if r.get('coercion_triggered') else 'no'}  protocols: {len(r.get('protocols_tested', []))}",
        "rpcclient":          lambda r: f"users: {len(r.get('users', []))}  groups: {len(r.get('groups', []))}",
        "smbclient":          lambda r: f"files: {len(r.get('files', []))}  connected: {r.get('connected', False)}",
        "snmp_enum":          lambda r: f"accessible: {r.get('accessible', r.get('count', 0) > 0)}  entries: {r.get('count', 0)}",
        "impacket_mssql":  lambda r: f"success: {r.get('success', False)}",
        "mongosh_query":   lambda r: f"success: {r.get('success', False)}",
        "redis_query":     lambda r: f"success: {r.get('success', False)}",
        "iis_shortname":  lambda r: f"vulnerable: {'YES' if r.get('vulnerable') else 'no'}  found: {r.get('count', 0)}",
        "awscli":         lambda r: f"success: {r.get('success', False)}",
        "gcloud":         lambda r: f"success: {r.get('success', False)}",
        "git_ops":        lambda r: f"action: {r.get('action', '?')}  count: {r.get('count', r.get('total', '?'))}",
        "semgrep":        lambda r: f"{r.get('count', 0)} finding(s)",
        "bandit":         lambda r: f"{r.get('count', 0)} finding(s)",
        "trufflehog":     lambda r: f"{r.get('count', 0)} secret(s)  verified: {r.get('verified_count', 0)}",
        "gitleaks":       lambda r: f"{r.get('count', 0)} secret(s)",
        "trivy":          lambda r: f"{r.get('count', 0)} CVE(s)  "
                                    + "  ".join(f"{k}: {v}" for k, v in (r.get('severity_counts') or {}).items()),
        "safety_check":   lambda r: f"{r.get('count', 0)} vulnerable dep(s)",
        "file_identify":    lambda r: r.get("file_type", "")[:60] or r.get("file_class", ""),
        "strings_extract":  lambda r: f"{r.get('total_strings', 0)} strings  urls: {len(r.get('urls', []))}  potential secrets: {len(r.get('potential_secrets', []))}",
        "readelf_analyze":  lambda r: f"arch: {r.get('elf_header', {}).get('Machine', '?')}  sections: {len(r.get('sections', []))}  libs: {len(r.get('shared_libs', []))}",
        "binwalk_scan":     lambda r: f"{r.get('count', 0)} signature(s) found",
        "yara_scan":        lambda r: f"{r.get('count', 0)} rule match(es)",
        "strace_run":       lambda r: f"{r.get('total_syscalls', 0)} syscalls  network: {len(r.get('network_calls', []))}  suspicious: {len(r.get('suspicious', []))}",
        "ltrace_run":       lambda r: f"{r.get('total_calls', 0)} lib calls  auth: {len(r.get('auth_related', []))}  crypto: {len(r.get('crypto_calls', []))}",
        "run_script":       lambda r: f"exit {r.get('exit_code', '?')}  "
                                      f"out: {len(r.get('stdout', ''))}b  err: {len(r.get('stderr', ''))}b",
}


def _result_summary(tool_name: str, result: dict) -> str:
    if not isinstance(result, dict):
        return ""
    if "error" in result:
        return f"error: {result['error']}"
    fn = _RESULT_SUMMARY_FNS.get(tool_name)
    try:
        return fn(result) if fn else ""
    except Exception:
        return ""


# ── Smart preview extractors (#19) ───────────────────────────────────────────
# When a tool result is offloaded to an artifact, these extract the high-signal
# subset for the LLM preview instead of a dumb first-1200-chars truncation.
# Each returns a compact string ≤ 2000 chars focused on actionable content.

def _preview_nmap(r: dict) -> str:
    parts = []
    for host in (r.get("hosts") or [])[:6]:
        h = host.get("host", "?")
        os_match = host.get("os_match", "")
        if os_match:
            parts.append(f"{h} (OS: {os_match})")
        for p in (host.get("open_ports") or [])[:12]:
            svc = f"{p.get('service', '')} {p.get('version', '')}".strip()
            parts.append(f"  {h}:{p.get('port', '?')}/{p.get('protocol', 'tcp')} {svc}")
    return "\n".join(parts)[:2000]

def _preview_nuclei(r: dict) -> str:
    parts = []
    for f in (r.get("findings") or r.get("results") or [])[:15]:
        sev = f.get("severity", "?").upper()
        name = f.get("template_id") or f.get("name", "?")
        matched = f.get("matched_at") or f.get("host", "")
        parts.append(f"[{sev}] {name} → {matched}")
    return "\n".join(parts)[:2000] if parts else ""

def _preview_gobuster(r: dict) -> str:
    parts = []
    for entry in (r.get("results") or r.get("paths") or [])[:25]:
        if isinstance(entry, dict):
            path = entry.get("path", entry.get("url", "?"))
            status = entry.get("status", entry.get("status_code", ""))
            size = entry.get("size", "")
            parts.append(f"  {status}  {path}" + (f"  ({size}b)" if size else ""))
        else:
            parts.append(f"  {entry}")
    return "\n".join(parts)[:2000] if parts else ""

def _preview_ffuf(r: dict) -> str:
    parts = []
    for entry in (r.get("results") or [])[:20]:
        if isinstance(entry, dict):
            inp = entry.get("input", {})
            val = inp.get("FUZZ", "") if isinstance(inp, dict) else ""
            status = entry.get("status", "")
            length = entry.get("length", "")
            parts.append(f"  {status}  {val}" + (f"  len={length}" if length else ""))
    return "\n".join(parts)[:2000] if parts else ""

def _preview_netexec(r: dict) -> str:
    parts = []
    if r.get("authenticated"):
        parts.append("AUTHENTICATED" + (" — PWNED" if r.get("pwned") else ""))
    for s in (r.get("shares") or [])[:10]:
        name = s.get("name", s) if isinstance(s, dict) else s
        parts.append(f"  share: {name}")
    for u in (r.get("users") or [])[:10]:
        parts.append(f"  user: {u}")
    return "\n".join(parts)[:2000] if parts else ""

def _preview_enum4linux(r: dict) -> str:
    parts = []
    if r.get("null_session"):
        parts.append("NULL SESSION: yes")
    for u in (r.get("users") or [])[:15]:
        parts.append(f"  user: {u}")
    for s in (r.get("shares") or [])[:10]:
        name = s.get("name", s) if isinstance(s, dict) else s
        parts.append(f"  share: {name}")
    return "\n".join(parts)[:2000] if parts else ""

def _preview_ldapsearch(r: dict) -> str:
    parts = [f"Total entries: {r.get('total', '?')}"]
    for u in (r.get("users") or [])[:10]:
        parts.append(f"  user: {u}")
    for g in (r.get("groups") or [])[:10]:
        name = g.get("name", g) if isinstance(g, dict) else g
        parts.append(f"  group: {name}")
    return "\n".join(parts)[:2000]

def _preview_bloodhound(r: dict) -> str:
    parts = []
    for key in ("users", "groups", "computers", "domains"):
        items = r.get(key, [])
        if items:
            parts.append(f"{key}: {len(items)}")
    if r.get("paths"):
        for p in r["paths"][:5]:
            parts.append(f"  path: {p}")
    return "\n".join(parts)[:2000] if parts else ""

def _preview_run_script(r: dict) -> str:
    parts = [f"exit_code={r.get('exit_code', '?')}"]
    stdout = (r.get("stdout") or "")
    stderr = (r.get("stderr") or "")
    if stdout:
        lines = stdout.strip().splitlines()
        parts.append(f"stdout ({len(lines)} lines):")
        for ln in lines[:15]:
            parts.append(f"  {ln[:200]}")
        if len(lines) > 15:
            parts.append(f"  ... {len(lines) - 15} more lines")
    if stderr:
        lines = stderr.strip().splitlines()
        parts.append(f"stderr ({len(lines)} lines):")
        for ln in lines[:5]:
            parts.append(f"  {ln[:200]}")
    return "\n".join(parts)[:2000]


_SMART_PREVIEW_FNS: dict = {
    "nmap_scan":        _preview_nmap,
    "nuclei_scan":      _preview_nuclei,
    "gobuster_dir":     _preview_gobuster,
    "ffuf":             _preview_ffuf,
    "netexec":          _preview_netexec,
    "enum4linux_ng":    _preview_enum4linux,
    "ldapsearch_query": _preview_ldapsearch,
    "bloodhound_python": _preview_bloodhound,
    "run_script":       _preview_run_script,
}


def _smart_preview(tool_name: str, result) -> str:
    """Extract a focused preview from a tool result. Falls back to dumb truncation."""
    if isinstance(result, dict):
        fn = _SMART_PREVIEW_FNS.get(tool_name)
        if fn:
            try:
                preview = fn(result)
                if preview:
                    return preview
            except Exception:
                pass
    text = result if isinstance(result, str) else json.dumps(result, default=str)
    return text[:1200]


class Orchestrator:
    def __init__(
        self,
        llm_client: LLMClient,
        tool_registry: ToolRegistry,
        results_dir: Path,
        log_callback: Optional[Callable] = None,
        quiet: bool = False,
        engagement_state: Optional[EngagementState] = None,
        interrupt_queue: Optional[queue.Queue] = None,
        active_persona: str = "",
        save_individual_runs: bool = True,
        session_logger=None,
        artifact_store: Optional[ArtifactStore] = None,
        job_manager: Optional[JobManager] = None,
        control_queue: Optional[queue.Queue] = None,
        engagement_store=None,
        tool_confirm_cb: Optional[Callable] = None,
    ):
        self.llm = llm_client
        self.tools = tool_registry
        self.results_dir = results_dir
        self._store = engagement_store
        self._tool_confirm_cb = tool_confirm_cb
        self.results_dir.mkdir(exist_ok=True)
        self._log_callback = log_callback
        self._quiet = quiet
        # Mid-agent control channel: "abort" parks the agent (after the operator
        # kills its processes); "resume"/"skip" release it. See _check_control.
        self.control_queue: queue.Queue = control_queue or queue.Queue()
        self.state = engagement_state
        self.interrupt_queue: queue.Queue = interrupt_queue or queue.Queue()
        self._save_individual_runs = save_individual_runs
        self._session_logger = session_logger
        # Default store resolves into the active assessment folder (artifacts_dir())
        # so offloaded output stays with the assessment; ARTIFACTS_DIR is the
        # fallback only when no assessment is active (CLI single runs / tests).
        self._artifacts = artifact_store or ArtifactStore(artifacts_dir())
        # Signatures of artifact slices already pulled into context (read offset/limit
        # or grep pattern) — used to flag a literal re-read so the agent doesn't loop
        # re-fetching the same bytes.
        self._artifact_views: set[str] = set()
        # Live child-process registry — lets the operator kill a single job
        # (/job kill) or every in-flight process (/abort). Tools register via
        # core.proc.run; foreground calls and jobs bind to it below.
        self._procs = ProcessRegistry()
        self._jobs = job_manager or JobManager(self._procs)
        self._shells = ShellManager()
        # Secret values seen this session (recorded identities + secrets passed into
        # tool calls). Redaction draws on this so a secret is masked from its
        # FIRST appearance — not only after record_identity adds it to state.
        self._secret_values: set[str] = set()
        # Last UI-state fingerprint — state_update is only emitted when the panels
        # would actually change, so a run of tool calls that adds no new intel does
        # not flood the TUI with redundant full-state re-posts.
        self._last_ui_state_sig: tuple | None = None
        # Worker label (parallel mode) — set on a clone so its activity is
        # attributable in the interleaved stream. Empty for the canonical orch.
        self._label: str = ""
        # Count of successful commands driven on a reverse/bind shell. Feeds the
        # sliding turn budget so actively working a foothold counts as progress (the
        # agent isn't killed mid local-enum just because it hasn't annotated yet).
        self._shell_exec_ok = 0
        # Count of background jobs (scans/cracks) delivered with a real result. A
        # delivered result is genuinely new information, so it feeds the sliding
        # turn budget — backgrounding a long scan must not starve the budget while
        # the agent does other work waiting for it.
        self._jobs_progress = 0

        if _BASE_INSTRUCTIONS_PATH.exists():
            self._base_instructions = _BASE_INSTRUCTIONS_PATH.read_text(encoding="utf-8") + "\n\n---\n\n"
        else:
            self._base_instructions = ""

        from core.config import get as _cfg_get
        if _cfg_get("lab_mode", False):
            self._base_instructions += (
                "## Lab mode — no writeups or walkthroughs\n\n"
                "This is a lab / training environment. You MUST NOT use web search or "
                "page-fetch tools to look up the solution to this target. Reading how "
                "someone else compromised this environment defeats the exercise and "
                "invalidates the result.\n\n"
                "- **Never search for or open a writeup, walkthrough, solution guide, "
                "video, or solution repo for this target** — not by name, IP, hostname, "
                "theme, or any combination. This includes HackTheBox writeups (official "
                "and community), 0xdf/IppSec-style posts, GitHub solution repos, and "
                "forum threads about the target.\n"
                "- **General technical research is allowed and encouraged.** The line is: "
                "research the *technology*, never the *answer to this target*. Look up a "
                "CVE's mechanics, a tool's syntax, a protocol's behavior, an exploit "
                "primitive — then apply it yourself.\n"
                "- If a search result turns out to be a writeup for this target, do not "
                "open it. Derive the path from the target's own behavior.\n\n---\n\n"
            )

        self._active_persona = active_persona
        self._persona_instructions = ""
        if active_persona:
            agents_base = Path(__file__).parent.parent / "agents"
            persona_path = (agents_base / active_persona / "persona.md").resolve()
            # Guard against path traversal in the persona name
            if str(persona_path).startswith(str(agents_base.resolve())) and persona_path.exists():
                body = persona_path.read_text(encoding="utf-8")
                # Strip the YAML frontmatter (name/description/agents allowlist) — it's
                # metadata for loading/routing, not instructions for the model.
                body = re.sub(r"^---\n.*?\n---\n", "", body, count=1, flags=re.DOTALL)
                self._persona_instructions = body.strip() + "\n\n---\n\n"

    def clone_for_worker(self, state: EngagementState, label: str = "") -> "Orchestrator":
        """A sibling Orchestrator for a parallel worker — its OWN forked `state` and
        control/interrupt queues, but the SAME live singletons as this one.

        Sharing the process registry, job manager, shell manager, and secret set is
        deliberate: the operator's /abort (which kills this orch's `_procs`) must
        reach a worker's child processes too; reverse shells and background jobs are
        engagement-wide; and a secret seen by ANY worker must be masked everywhere.
        State is the only thing isolated — workers mutate their fork, and the driver
        folds the deltas back with `merge_from` after they join.
        """
        w = Orchestrator(
            self.llm, self.tools, self.results_dir,
            log_callback=self._log_callback, quiet=self._quiet,
            engagement_state=state,
            interrupt_queue=queue.Queue(),       # per-worker — operator interrupts don't fan out
            active_persona=self._active_persona,
            save_individual_runs=self._save_individual_runs,
            session_logger=self._session_logger,
            artifact_store=self._artifacts,
            job_manager=self._jobs,              # shared → bound to the shared _procs
            control_queue=queue.Queue(),
            engagement_store=self._store,
            tool_confirm_cb=self._tool_confirm_cb,
        )
        w._procs = self._procs
        w._shells = self._shells
        w._secret_values = self._secret_values
        w._label = label
        return w

    def _emit(self, event_type: str, **data) -> None:
        # Mask confirmed-credential secrets in logs/UI; skip credential/state_update.
        if (self.state and any(c.verified for c in self.state.identities)
                and event_type not in ("state_update", "credential")):
            data = self._redact_obj(data)
        if self._session_logger:
            try:
                self._session_logger.log(event_type, data)
            except Exception:
                logging.getLogger(__name__).warning("session_logger.log failed", exc_info=True)
        if self._log_callback:
            try:
                self._log_callback({"type": event_type, **data})
            except Exception:
                logging.getLogger(__name__).warning("log_callback failed", exc_info=True)

    def _store_warn(self, msg: str) -> None:
        """Surface a DB persistence failure to session log + TUI."""
        self._emit("warning", message=msg)

    def _persist(self, method: str, *args, **kwargs) -> bool:
        return safe_store_call(self._store, method, *args,
                               warn_cb=self._store_warn, **kwargs)

    # ── sliding turn budget (progress detection) ────────────────────────────────

    def _progress_fingerprint(self, run) -> tuple:
        """A monotonic snapshot of everything that counts as real progress in a run:
        banked findings (and verified ones), credentials, flags, planted changes,
        discovered surfaces/services, live shell sessions, and commands driven on a
        shell. A change in ANY component between turns means the agent advanced — the
        signal the sliding turn budget uses to refuse to kill a working exploit."""
        st = self.state
        creds   = len(st.identities) if st else 0
        vcreds  = sum(1 for c in st.identities if c.verified) if st else 0
        flags   = len(st.flags) if st else 0
        persist = len(st.persistence) if st else 0
        surf    = len(st.surfaces) if st else 0
        svc     = len(st.services) if st else 0
        try:
            shells = len(self._shells.sessions()) if self._shells else 0
        except Exception:
            shells = 0
        findings = len(run.findings)
        vfind    = sum(1 for f in run.findings if getattr(f, "verified", False))
        hyp_resolved = sum(1 for h in st.hypotheses if h.status != "open") if st else 0
        return (findings, vfind, creds, vcreds, flags, persist, surf, svc,
                shells, self._shell_exec_ok, self._jobs_progress, hyp_resolved)

    @staticmethod
    def _forward_progress(fp: tuple, last: tuple) -> bool:
        """True if any progress counter went UP since the last turn (a session
        dropping while a finding lands still reads as progress)."""
        return any(a > b for a, b in zip(fp, last))

    # Pollers/meta tools that aren't substantive "actions" worth carrying forward.
    _HANDOFF_SKIP_TOOLS = frozenset({
        "check_jobs", "list_shells", "wait", "read_artifact", "grep_artifact",
        "list_scripts", "safety_check",
    })

    def _synthesize_handoff(self, run, last_text: str) -> str:
        """Build a substantive handoff when a run ends without a clean text close-out
        (cap-stop, conclude, error). The old behaviour handed off only `last_text`,
        which on a tool-busy cap-stop is often a scrap or empty — so the next agent
        inherited nothing of what was actually accomplished. This combines the last
        reasoning with the run's real work: findings recorded, the most recent
        meaningful tool actions, and any live shell sessions. Secrets are masked by
        the caller (_redact_secrets) before it is stored/handed off.
        """
        parts: list[str] = []
        if last_text and last_text.strip():
            parts.append(last_text.strip())

        # Live foothold sessions — the single most important thing to carry forward.
        try:
            shells = self._shells.sessions() if self._shells else []
        except Exception:
            shells = []
        if shells:
            parts.append(
                f"{len(shells)} live shell session(s) are OPEN — drive them with "
                "shell_exec; do NOT re-exploit to re-establish access.")

        # Findings annotated during this run.
        titles = [getattr(f, "title", "") for f in (run.findings or []) if getattr(f, "title", "")]
        if titles:
            parts.append("Findings recorded this run: " + "; ".join(titles[:6]))

        # The most recent substantive tool actions, oldest→newest, so the next agent
        # sees the exact thread that was in flight when the budget ran out.
        actions: list[str] = []
        for tc in reversed(run.tool_calls or []):
            name = getattr(tc, "tool_name", "")
            if not name or name in self._HANDOFF_SKIP_TOOLS:
                continue
            cmd = (getattr(tc, "command_str", None) or "").strip()
            actions.append(f"{name}: {cmd[:140]}" if cmd else name)
            if len(actions) >= 6:
                break
        if actions:
            parts.append("Most recent actions (in flight at stop):\n- "
                         + "\n- ".join(reversed(actions)))

        # The active test plan's open items ARE the forward thread — surface them so a
        # cap-stopped run hands off "continue these next steps", not just a command
        # list. Without this the next agent re-plans from findings and drops the chain.
        plans = getattr(self.state, "plans", None) or []
        if plans:
            open_items = [it for it in (plans[-1].items or [])
                          if getattr(it, "status", "pending") not in ("succeeded", "failed")]
            steps = [(getattr(it, "action", "") or "").strip()[:160]
                     for it in open_items[:5] if (getattr(it, "action", "") or "").strip()]
            if steps:
                label = getattr(plans[-1], "surface_label", "") or ""
                parts.append(f"Planned next steps{(' for ' + label) if label else ''} "
                             "(continue these before re-planning):\n- " + "\n- ".join(steps))

        return "\n\n".join(parts).strip()

    def _live_shells_block(self) -> str:
        """An opening-context section listing live foothold sessions this engagement
        already holds, so an agent taking over knows it can drive them with shell_exec
        instead of re-exploiting from scratch. Empty when there are none."""
        if not self._shells:
            return ""
        try:
            live = [s for s in self._shells.sessions() if s.get("alive")]
        except Exception:
            return ""
        if not live:
            return ""
        lines = ["**Active shell sessions you ALREADY HOLD** "
                 "(a prior step caught these — USE them, do not re-exploit to get a shell):"]
        for s in live:
            os_hint = f", {s['os_hint']}" if s.get("os_hint") else ""
            lines.append(f"  • session {s['id']} — from {s.get('from', '?')}{os_hint}. "
                         f"Drive it with shell_exec(session_id='{s['id']}', command=...).")
        lines.append("Pick up from this foothold: enumerate locally, escalate privileges, "
                     "and pursue the objective through the session you have.")
        return "\n".join(lines)

    def _artifact_index_block(self) -> str:
        """An index of full raw tool outputs captured this engagement, so any agent
        can pull the exact bytes of an earlier command (read_artifact / grep_artifact)
        instead of re-running it. The context block carries summaries + recent output
        snippets; this is the escape hatch to the complete record."""
        store = getattr(self, "_artifacts", None)
        if store is None:
            return ""
        try:
            items = store.recent(12)
        except Exception:
            return ""
        if not items:
            return ""
        lines = ["**Captured artifacts** (full raw output from earlier tool runs — "
                 "read with read_artifact(artifact_id=...) or grep_artifact to get the "
                 "complete bytes, don't re-run the command):"]
        for a in items:
            lines.append(f"  • {a.get('artifact_id')} — {a.get('label', 'output')} "
                         f"({a.get('lines', '?')} lines)")
        return "\n".join(lines)

    def _scope_block(self, tool_name: str, inputs) -> Optional[str]:
        """Hard-block reason if a scanning/enum tool is aimed at a target outside the
        authorized scope, else None. Scope is a contract boundary: the agent is told
        to stay in scope, but this ENFORCES it at the tool boundary so a discovered
        IP (e.g. a DC's second DNS A record, or a PTR-leaked host) cannot be scanned
        just because the model decided to pivot."""
        if not self.state or tool_name not in _SCOPE_GATED_TOOLS or not isinstance(inputs, dict):
            return None
        target = next((str(inputs[k]).strip() for k in _TARGET_KEYS
                       if isinstance(inputs.get(k), str) and inputs[k].strip()), None)
        if not target or self.state.in_scope(target):
            return None
        scope = ", ".join(self.state.scope_targets) or "(the authorized target only)"
        return (f"{target!r} is OUTSIDE the engagement scope — {tool_name} was NOT run "
                f"(hard-blocked). Authorized scope: {scope}. A domain controller's DNS "
                f"often points at extra IPs/interfaces; that does not put them in scope. "
                f"Do not scan or probe this target. If it genuinely belongs in scope, "
                f"annotate it as a recon finding so the operator can add it with /scope add.")

    def _web_research_block(self, inputs) -> Optional[str]:
        """Reason string if a web_search/fetch_url call would leak engagement specifics
        to a third party (or web research is disabled), else None. This is the context-
        aware OPSEC guard — it knows the actual scope hosts and discovered credentials,
        which the standalone tool cannot."""
        from core.config import get as _get
        if not _get("web_search", True):
            return "web research is disabled (allow_web_search=false)"
        if not isinstance(inputs, dict):
            return None
        blob = " ".join(str(v) for v in inputs.values() if isinstance(v, (str, int, float)))
        low = blob.lower()
        if _IPV4_RE.search(blob) or _IPV6_RE.search(blob):
            return "it contains an IP address"
        m = _INTERNAL_TLD_RE.search(blob)
        if m:
            return f"it contains an internal hostname ('{m.group(0)}')"
        if self.state:
            from core.engagement_state import _extract_host
            hosts = set(self.state.scope_targets or []) | set(self.state.out_of_scope or [])
            hosts |= set(self.state.recon.host_names.keys()) | set(self.state.recon.host_names.values())
            for h in hosts:
                host = _extract_host(h)
                if host and len(host) >= 4 and host.lower() in low:
                    return f"it names the engagement target ('{host}')"
            for c in self.state.identities:
                if c.secret and len(c.secret) >= 4 and c.secret.lower() in low:
                    return "it contains a discovered credential value"
                u = (c.username or "").strip()
                if u and len(u) >= 4 and u.lower() not in _GENERIC_USERS and u.lower() in low:
                    return f"it contains a discovered username ('{u}')"
            for s in self._secret_values:
                if s and len(s) >= 6 and s.lower() in low:
                    return "it contains a captured secret"
        return None

    # ── foothold / reverse-shell meta-tools ─────────────────────────────────────

    def _handle_foothold(self, name: str, inputs: dict, source_agent: str) -> dict:
        if name == "list_shells":
            return {"sessions": self._shells.sessions()}

        if name == "shell_exec":
            sid = inputs.get("session_id", "")
            cmd = inputs.get("command", "")
            if not sid or not cmd:
                return {"error": "session_id and command are required"}
            res = self._shells.exec(sid, cmd, timeout=inputs.get("timeout", 15))
            if isinstance(res, dict):             # so the on-target command lands in the report log
                res.setdefault("_command", f"[shell {sid}] {cmd}")
            if "output" in res and not res.get("error"):
                self._shell_exec_ok += 1          # active foothold work → budget progress
                if self.state:                    # driving a shell = confirmed + stabilized exec
                    self.state.note_exec_confirmed()
                    self.state.note_shell_confirmed()
            self._emit("shell_exec", session_id=sid, command=cmd,
                       summary=(res.get("output", "")[:120] if "output" in res else res.get("error", "")))
            return res

        if name == "start_listener":
            from core.utils import get_interface_ip
            ip = get_interface_ip(inputs.get("interface", "tun0"))
            res = self._shells.start_listener(inputs.get("port", 4444), attacker_ip=ip)
            if res.get("listening"):
                self._print(f"  [magenta][listener][/magenta] {ip}:{res.get('port')}")
                self._emit("listener_started", ip=ip, port=res.get("port"))
            return res

        if name == "record_persistence":
            if not self.state:
                return {"recorded": False, "error": "no engagement state"}
            host = inputs.get("host", "")
            kind = inputs.get("kind", "other")
            if not host:
                return {"recorded": False, "error": "host is required"}
            item = self.state.add_persistence(
                kind=kind, host=host, detail=inputs.get("detail", ""),
                before=inputs.get("before", ""),
                cleanup=inputs.get("cleanup", ""), os=inputs.get("os", ""),
                source_agent=source_agent,
            )
            self.state.note_persistence_recorded()   # foothold made durable → clears stabilize nudge
            self._print(f"  [bold yellow][change][/bold yellow] {kind} @ {host}")
            self._emit("persistence", kind=kind, host=host, detail=item.detail,
                       before=item.before, cleanup=item.cleanup, os=item.os)
            return {"recorded": True, "kind": kind, "host": host}

        return {"error": f"unknown foothold tool {name!r}"}

    # ── secret redaction (logs / UI / findings) ─────────────────────────────────

    # Tool-input keys whose values are secrets, and flag tokens that precede a
    # secret on a command line — used to mask a secret on its FIRST appearance.
    _SECRET_KEYS = {"password", "passwd", "pass", "secret", "hash", "ntlm",
                    "nthash", "token", "api_key", "apikey"}
    _SECRET_FLAGS = ("-p", "--password", "-H", "--hash", "-W", "--smb-pass")

    def _register_input_secrets(self, inputs: dict, tool_name: str = "") -> None:
        """Harvest secret-bearing values from a tool call's inputs into the
        redaction set, so they are masked from the very first emit/log line."""
        if not isinstance(inputs, dict):
            return
        for k, v in inputs.items():
            if isinstance(v, str) and v and k.lower() in self._SECRET_KEYS:
                self._secret_values.add(v)
            # Parse "-p <pass>" / "--password=<pass>" out of flag/command strings.
            elif isinstance(v, str) and v and k.lower() in ("flags", "command", "args", "extra"):
                toks = v.split()
                for i, t in enumerate(toks):
                    # space-separated form: "-p secret"
                    if t in self._SECRET_FLAGS and i + 1 < len(toks):
                        self._secret_values.add(toks[i + 1])
                    # equals form: "-p=secret" / "--password=secret"
                    for fl in self._SECRET_FLAGS:
                        if t.startswith(fl + "=") and len(t) > len(fl) + 1:
                            self._secret_values.add(t[len(fl) + 1:])

    def _redact_secrets(self, text: str) -> str:
        """Mask secrets of CONFIRMED (verified) credentials only. Skip generic
        words/usernames and anything that's part of an in-scope hostname/target."""
        if not isinstance(text, str) or not self.state:
            return text
        protected = self._scope_strings()
        for c in self.state.identities:
            s = c.secret
            if not (c.verified and s and len(s) >= 5 and s in text):
                continue
            if s.lower() in _GENERIC_USERS:                  # don't mangle usernames
                continue
            if any(s.lower() in host for host in protected):  # don't mangle hostnames
                continue
            text = text.replace(s, c.secret_masked or mask_secret(s))
        return text

    def _scope_strings(self) -> set[str]:
        """In-scope hostnames/targets (lower-cased), protected from redaction."""
        out: set[str] = set()
        st = self.state
        if not st:
            return out
        for t in st.scope_targets:
            if t:
                out.add(t.lower())
        for h in st.recon.host_names.values():
            if h:
                out.add(h.lower())
        if st.target:
            out.add(st.target.lower())
        return out

    def _redact_obj(self, obj):
        if isinstance(obj, str):
            return self._redact_secrets(obj)
        if isinstance(obj, dict):
            return {k: self._redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._redact_obj(v) for v in obj]
        return obj

    def _print(self, *args, **kwargs) -> None:
        if not self._quiet:
            console.print(*args, **kwargs)

    # ── interrupt queue ───────────────────────────────────────────────────────

    def _drain_interrupts(self) -> list[str]:
        messages = []
        while True:
            try:
                messages.append(self.interrupt_queue.get_nowait())
            except queue.Empty:
                break
        return messages

    def _clear_control(self) -> None:
        """Drop any stale control signals so they don't leak across agents."""
        while True:
            try:
                self.control_queue.get_nowait()
            except queue.Empty:
                return

    def _handle_control(self, run) -> bool:
        """Operator mid-agent control. On a pending 'abort' (the UI already killed
        this agent's processes), park the agent and block until the operator
        releases it: 'resume' continues THIS agent (the guidance they typed is
        injected on the next turn), 'skip' stops it so the pipeline advances.
        Returns True only when the run should stop (skip)."""
        aborting = False
        while True:
            try:
                sig = self.control_queue.get_nowait()
            except queue.Empty:
                break
            if sig == "abort":
                aborting = True
                break   # stop draining — leave any release signal for the wait below
            # stray 'resume'/'skip' without a pending abort are stale — ignore
        if not aborting:
            return False

        self._print("[yellow]⏸ Agent held by operator — type guidance, then "
                    "/continue (resume) or /skip (next agent).[/yellow]")
        self._emit("agent_held", agent=run.agent)
        while True:
            sig = self.control_queue.get()      # blocks until the operator decides
            if sig == "resume":
                self._print("[green]▶ Resuming with operator guidance.[/green]")
                self._emit("agent_resumed", agent=run.agent)
                return False
            if sig == "skip":
                self._print("[yellow]⏭ Skipping agent — advancing to next.[/yellow]")
                self._emit("agent_skipped", agent=run.agent)
                run.status = "aborted"
                if not run.summary:
                    run.summary = "[Operator aborted this agent and skipped to the next.]"
                return True
            # ignore extra 'abort' signals while already held

    # ── main run loop ─────────────────────────────────────────────────────────

    def run(
        self,
        agent: AgentDefinition,
        target: str,
        objective: Optional[str] = None,
        max_turns: int = 20,
        all_findings: Optional[list] = None,
        should_continue: Optional[Callable[[], bool]] = None,
    ) -> EngagementRun:
        run = EngagementRun(agent=agent.name, target=target)
        self._clear_control()   # no stale abort/resume/skip carried from a prior agent

        self._print(Panel(
            f"[bold green]Engagement started[/bold green]\n"
            f"Agent:  {agent.name}\n"
            f"Target: {target}\n"
            f"Run ID: {run.id}"
        ))
        self._emit("agent_start", agent=agent.name, target=target, run_id=run.id)

        from core.config import (get_model_for_agent, get_global_model,
                                  get as _config_get)
        # Full-transcript debug capture (off unless /debug on). Re-read per agent so a
        # mid-engagement toggle takes effect on the next agent; appended to one file.
        from core import debug_capture
        debug_capture.configure(self.results_dir / "llm_debug.log",
                                bool(_config_get("debug", False)))
        effective_model = get_model_for_agent(agent.name) or get_global_model() or agent.model

        # Contextual tool filtering (#61): when the agent has scope:* and there
        # is an active surface, rank tools by relevance to the surface's domain
        # so the LLM schema is focused rather than showing 85+ tools.
        from core.tool_registry import SERVICE_DOMAIN_MAP
        _ctx_tags: list[str] = []
        if self.state:
            active_surfaces = [s for s in self.state.surfaces if s.status == "active"]
            for s in active_surfaces:
                svc = (s.service or "").lower()
                _ctx_tags.extend(SERVICE_DOMAIN_MAP.get(svc, []))
            _ctx_tags = list(dict.fromkeys(_ctx_tags))  # dedupe, preserve order
        available_tools = self.tools.get_contextual(agent.scope, _ctx_tags)
        phase = agent.metadata.get("phase", "assessment")
        # Meta-tools available everywhere; plan/surface gated by phase.
        meta_defs = [ANNOTATE_DEF, FOLLOWUP_DEF, GREP_ARTIFACT_DEF, READ_ARTIFACT_DEF]
        # Retrievable domain methodology — available to any agent that works a target,
        # so the generalist can pull a playbook instead of routing to a specialist.
        if phase not in ("planning", "reporting"):
            meta_defs.append(LOAD_PLAYBOOK_DEF)
        # The report writer submits the deliverable narrative through a tool (robust
        # capture) rather than a fenced blob in its final message.
        if phase == "reporting":
            meta_defs.append(WRITE_REPORT_DEF)
        if "record_plan" in agent.scope or phase == "planning":
            meta_defs.append(RECORD_PLAN_DEF)
        # Any agent that actively touches a target may discover a new surface;
        # only the tool-less planning/reporting phases are excluded.
        if "register_surface" in agent.scope or phase not in ("planning", "reporting"):
            meta_defs.append(REGISTER_SURFACE_DEF)
        # Any active phase can discover identities and run background jobs.
        if phase not in ("planning", "reporting"):
            meta_defs.append(RECORD_IDENTITY_DEF)
            meta_defs.append(MERGE_IDENTITY_DEF)
            meta_defs.append(RECORD_SERVICE_DEF)
            meta_defs.append(RECORD_FACT_DEF)
            meta_defs.append(RECORD_HYPOTHESIS_DEF)
            meta_defs.append(RECORD_COVERAGE_DEF)
            meta_defs.append(CHECK_JOBS_DEF)
            meta_defs.append(WAIT_DEF)      # let the agent actually wait for a reset/reboot
            meta_defs.append(CONCLUDE_DEF)
            # Script library — only for agents that can write scripts.
            if any(s in agent.scope for s in ("run_script", "*")):
                meta_defs.append(LIST_SCRIPTS_DEF)
            # Foothold / blind-RCE meta-tools
            meta_defs += [START_LISTENER_DEF, SHELL_EXEC_DEF, LIST_SHELLS_DEF, RECORD_PERSIST_DEF]
            # CTF flag capture — only when running the CTF persona.
            if self._active_persona == "pentest-ctf":
                meta_defs.append(RECORD_FLAG_DEF)
            # IOC tracking — redteam and pentest personas.
            if self._active_persona in ("redteam", "pentest"):
                meta_defs.append(RECORD_IOC_DEF)
            # Achievement tracking — pentest and redteam record milestones without halting.
            if self._active_persona in ("redteam", "pentest"):
                meta_defs.append(RECORD_ACHIEVEMENT_DEF)
        tool_schemas = [t.to_api_format() for t in available_tools] + meta_defs

        # Planning does not annotate findings — it only records a plan.
        schema_instructions = "" if phase == "planning" else FINDINGS_SCHEMA_INSTRUCTIONS
        system = self._persona_instructions + self._base_instructions + agent.system_prompt + schema_instructions

        # Build initial message with engagement state context
        base_objective = objective or f"Begin assessment on target: {target}"
        if self.state and (self.state.has_context() or all_findings):
            context_block = self.state.build_context_block(all_findings or [])
            user_message = f"{context_block}\n\n{base_objective}"
        else:
            user_message = base_objective

        # Live footholds + captured artifacts are held on the orchestrator, not the
        # engagement state, so build_context_block can't see them — inject them here.
        # The shells block stops an agent re-exploiting a session it already holds; the
        # artifact index lets it pull the FULL raw output of any earlier command on
        # demand (read_artifact/grep_artifact) rather than re-running it. Prepended so
        # the most up-to-date, actionable context sits at the top of the brief.
        prefix = [b for b in (self._live_shells_block(), self._artifact_index_block()) if b]
        if prefix:
            user_message = "\n\n".join(prefix) + "\n\n" + user_message

        messages = [{"role": "user", "content": user_message}]

        # Turn budget. max_turns <= 0 means unlimited — the agent runs until it stops
        # on its own. Otherwise the budget is a SLIDING "turns since last progress"
        # window, not a hard total: every turn that banks something real (a finding,
        # credential, flag, a reverse shell connecting, or a successful command on a
        # held shell) resets the no-progress counter. This is what stops a hard cap
        # from killing an agent in the MIDDLE of a working exploit (e.g. local enum
        # right after catching a shell). An absolute ceiling still bounds a runaway.
        import itertools
        from core.config import get as _cfg_get
        unlimited = max_turns <= 0
        extend_on_progress = bool(_cfg_get("sliding_turns", True)) and not unlimited
        progress_factor = max(1, int(_cfg_get("turn_ceiling_factor", 5) or 5))
        hard_ceiling = 0 if unlimited else max_turns * progress_factor
        no_progress_turns = 0
        last_progress_fp = self._progress_fingerprint(run)
        turn_iter = itertools.count() if (unlimited or extend_on_progress) else range(max_turns)

        # Loop-nudge state: count identical tool calls and nudge (redirect) the
        # agent off a rut instead of letting it spin until the hard turn cap.
        nudge_threshold = int(_cfg_get("repeat_nudge", 3) or 0)
        # Tools that are legitimately called repeatedly with identical args
        # (polling an OOB listener, background jobs, or for a reverse shell) — a
        # repeat is normal operation for these, so they are excluded from nudging.
        nudge_exempt = set(_cfg_get("nudge_exempt_tools", ()) or ())
        call_counts: dict[str, int] = {}
        nudged: set[str] = set()
        # Pivot nudge (per-run): consecutive hard failures within this agent run.
        pivot_after = int(_cfg_get("pivot_nudge", 4) or 0)
        fail_streak = 0          # consecutive unproductive tool results
        # Fail-loop detection: track consecutive failures with the same call
        # signature — 4 identical failing calls means the approach is broken.
        # Capped at 10 entries to bound memory; check only reads the tail.
        _fail_sigs: list[str] = []
        _FAIL_LOOP_LIMIT = 4
        _FAIL_SIGS_CAP = 10
        # Reuse + grind nudges are ENGAGEMENT-level (counters live on self.state) so
        # they survive the agent cycling — thrash spread over many runs still trips.
        reuse_threshold = int(_cfg_get("reuse_nudge", 10) or 0)
        grind_threshold = int(_cfg_get("grind_nudge", 12) or 0)
        # Technique stagnation nudge: fires when N no-progress turns pass with the
        # same cluster of tools being used — catches "same objective, different args"
        # rabbit holes (e.g. buffer overflow compile/upload/test cycles, repeated
        # ldapmodify attempts on delegation attributes). Different from the loop nudge
        # (identical tool+args) and pivot nudge (consecutive failures).
        technique_stagnation_after = int(_cfg_get("technique_stagnation_nudge", 6) or 0)
        _technique_tools_per_turn: list[set[str]] = []
        _technique_nudge_count = 0
        _technique_last_cluster: set[str] = set()
        _technique_last_nudge_turn = 0
        _harvest_due = False
        _facts_nudged = False
        # Foothold-banking: turns after exec is confirmed to allow before nudging to
        # annotate it. Small — confirm exec, then bank within a turn or two.
        foothold_bank_after = int(_cfg_get("foothold_bank_nudge_after_turns", 2) or 0)
        # Capitalize-on-exec: turns of exec-confirmed-but-nothing-extracted before
        # nudging to loot the foothold (flag/creds/privesc) with the primitive it has;
        # re-fires every `cap_repeat` turns until something is banked.
        cap_after  = int(_cfg_get("foothold_capitalize_nudge_after_turns", 3) or 0)
        cap_repeat = int(_cfg_get("foothold_capitalize_repeat_turns", 5) or 0)
        # Last substantive agent text — becomes the handoff to the next agent if the
        # run ends without a clean text-only close-out (e.g. hits the turn cap).
        last_text = ""

        _last_ctx_tokens = 0  # actual API context size from previous response

        _settlement_warned = False

        try:
            for _turn in turn_iter:
                # Settlement warning — fire once when approaching budget exhaustion
                # so the agent can persist unpersisted knowledge before being stopped.
                if not _settlement_warned:
                    _near_limit = False
                    if extend_on_progress and max_turns > 2 and no_progress_turns >= max_turns - 2:
                        _near_limit = True
                    if hard_ceiling and _turn >= hard_ceiling - 2:
                        _near_limit = True
                    if _near_limit:
                        _settlement_warned = True
                        self._print("[yellow]⚠ Approaching budget limit — settlement phase[/yellow]")
                        self._emit("settlement_warning", turn=_turn)
                        _settle_text = (
                            "[Engine notice: you are running low on turns. Before your next "
                            "action, persist any unpersisted findings, credentials, facts, or "
                            "achievements NOW — call annotate_finding, record_identity, "
                            "record_fact, record_achievement for anything you have confirmed "
                            "but not yet recorded. Then continue with your most impactful "
                            "remaining action.]")
                        _inject_into_last_user_msg(messages, _settle_text)

                # Sliding turn budget: stop only after `max_turns` turns in a row
                # WITHOUT progress (each banked finding/cred/flag/shell/command reset
                # the counter below), with an absolute ceiling as a runaway backstop.
                # When extend-on-progress is off this is dead (range() bounds it).
                if extend_on_progress and (
                        no_progress_turns >= max_turns
                        or (hard_ceiling and _turn >= hard_ceiling)):
                    why = ("no progress for the turn budget" if no_progress_turns >= max_turns
                           else "absolute turn ceiling")
                    self._print(f"[yellow]Max turns reached ({why}) — stopping.[/yellow]")
                    run.status = "max_turns"
                    self._emit("agent_done", agent=run.agent, status=run.status,
                               findings_count=len(run.findings), cost=run.estimated_cost_usd,
                               max_turns=max_turns)
                    return run
                # Mid-agent operator control: /abort parks the agent here (its
                # processes are already killed) until /continue (resume THIS agent
                # with the guidance just typed) or /skip (advance to next agent).
                if self._handle_control(run):
                    break
                if should_continue is not None and not should_continue():
                    self._print("[yellow]⏱ Time/cost limit reached — pausing agent.[/yellow]")
                    run.status = "time_limit"
                    self._emit("error", error_type="backstop_limit",
                               message="Time/cost limit reached",
                               agent=run.agent, turn=_turn)
                    self._emit("agent_done", agent=run.agent, status=run.status,
                               findings_count=len(run.findings), cost=run.estimated_cost_usd)
                    return run
                # Check interrupt queue before each API call
                interrupts = self._drain_interrupts()
                if interrupts:
                    for msg in interrupts:
                        self._print(f"\n[bold magenta]⚡ Operator:[/bold magenta] {msg}")
                        self._emit("operator_interrupt", message=msg)
                    # Inject interrupts into the last user turn or as a new content block
                    if messages and messages[-1]["role"] == "user":
                        last = messages[-1]["content"]
                        interrupt_text = "\n".join(f"[Operator]: {m}" for m in interrupts)
                        if isinstance(last, list):
                            last.append({"type": "text", "text": interrupt_text})
                        else:
                            messages[-1]["content"] = last + "\n\n" + interrupt_text
                    else:
                        messages.append({"role": "user", "content":
                                         "\n".join(f"[Operator]: {m}" for m in interrupts)})

                # Deliver any background jobs that finished — their results are
                # injected into context so the agent does not have to poll.
                completed_jobs = self._jobs.poll_completed()
                if completed_jobs:
                    job_texts = [self._ingest_job(j, agent.name, run) for j in completed_jobs]
                    self._inject_user_text(messages, "\n\n".join(job_texts))
                    # A delivered scan/crack result is real new information — count
                    # it so backgrounding a long job doesn't starve the turn budget.
                    self._jobs_progress += sum(1 for j in completed_jobs if j.status == "done")

                # Announce any reverse shells that just connected back.
                new_shells = self._shells.poll_new_sessions()
                if new_shells:
                    notice = "\n".join(
                        f"[Reverse shell connected — session {s.id} from {s.addr[0]}:{s.addr[1]}. "
                        f"Drive it with shell_exec(session_id='{s.id}', command=...).]"
                        for s in new_shells)
                    self._print(f"\n[bold green]⚡ {len(new_shells)} reverse shell(s) connected[/bold green]")
                    for s in new_shells:
                        self._emit("shell_connected", session_id=s.id, addr=f"{s.addr[0]}:{s.addr[1]}")
                    self._inject_user_text(messages, notice)
                    if self.state and not self.state.exec_confirmed():
                        self.state.note_exec_confirmed()
                        _harvest_due = True

                # Objective declared achieved — CTF stops this agent's loop. Pentest/
                # redteam don't halt on concluded (it's converted to an achievement).
                # EXCEPT the reporting agent: it runs AFTER the engagement is concluded.
                if self.state and self.state.concluded and phase != "reporting" \
                        and self._active_persona == "pentest-ctf":
                    self._print(f"[green]■ Stopping — {self.state.concluded}[/green]")
                    run.status = "concluded"
                    break

                # Context compaction — summarize old turns when approaching the
                # context window.  Uses actual API token counts from the
                # previous response when available; falls back to the char
                # estimate on the very first turn.
                if _turn > 0:
                    threshold_pct = float(_cfg_get("compact_threshold", 60) or 60) / 100.0
                    keep_recent = int(_cfg_get("compact_keep_recent", 8) or 8)
                    window = _context_window_for(effective_model)
                    if _last_ctx_tokens > 0:
                        est_tokens = _last_ctx_tokens
                    else:
                        est_tokens = _estimate_message_tokens(messages, system)
                    if est_tokens > window * threshold_pct:
                        _did_compact = False
                        while est_tokens > window * threshold_pct:
                            prev = messages
                            messages = self._compact_messages(
                                messages, system, effective_model, keep_recent)
                            if messages is prev:
                                break  # nothing left to compact
                            _did_compact = True
                            est_tokens = _estimate_message_tokens(messages, system)
                        # Inject a situation brief so the agent retains structural
                        # awareness of the engagement state after narrative compaction.
                        if _did_compact and self.state:
                            brief = self.state.build_situation_brief(all_findings)
                            if brief:
                                _inject_into_last_user_msg(messages, brief)

                debug_capture.log_request(agent.name, _turn, effective_model,
                                          system, messages, tool_schemas)
                try:
                    response = self.llm.run(
                        model=effective_model,
                        system=system,
                        messages=messages,
                        tools=tool_schemas,
                    )
                except Exception as e:
                    # Capture the failed call for debug, then re-raise so the normal
                    # error handling (retry/abort/surface) is unchanged.
                    debug_capture.log_error(agent.name, _turn, e)
                    raise
                debug_capture.log_response(agent.name, _turn, response)

                usage = response.usage
                _last_ctx_tokens = (
                    usage.input_tokens
                    + getattr(usage, "cache_read_input_tokens", 0)
                    + getattr(usage, "cache_creation_input_tokens", 0)
                )
                run.token_usage.input_tokens       += usage.input_tokens
                run.token_usage.output_tokens      += usage.output_tokens
                run.token_usage.cache_read_tokens  += getattr(usage, "cache_read_input_tokens", 0)
                run.token_usage.cache_write_tokens += getattr(usage, "cache_creation_input_tokens", 0)
                run.estimated_cost_usd = estimate_cost(
                    effective_model,
                    run.token_usage.input_tokens,
                    run.token_usage.output_tokens,
                    run.token_usage.cache_read_tokens,
                    run.token_usage.cache_write_tokens,
                )
                self._emit(
                    "token_update",
                    run_id=run.id,
                    input=run.token_usage.input_tokens,
                    output=run.token_usage.output_tokens,
                    cache_read=run.token_usage.cache_read_tokens,
                    cost=run.estimated_cost_usd,
                )

                messages.append({"role": "assistant", "content": response.content})

                if getattr(response, "stop_reason", None) == "refusal":
                    raise ModelRefusalError(
                        f"{effective_model} refused this request (turn {_turn}, "
                        f"agent={agent.name}) — the persona/objective content tripped "
                        f"the model's own refusal, not an engine bug. Switch models."
                    )

                tool_use_blocks = [b for b in response.content if b.type == "tool_use"]
                text_blocks     = [b for b in response.content if b.type == "text"]

                if not tool_use_blocks:
                    for block in text_blocks:
                        self._extract_and_enrich(block.text, run, target)
                    # The agent's final, tool-free message is its real close-out —
                    # keep the whole thing (joined) as the handoff, not just block 1.
                    final_text = "\n".join(b.text for b in text_blocks if b.text.strip())
                    if final_text:
                        run.summary = final_text
                        last_text = final_text
                    break

                # Text blocks alongside tool_use are chain-of-thought reasoning
                for block in text_blocks:
                    if block.text.strip():
                        self._emit("agent_reasoning", text=block.text)
                        last_text = block.text

                tool_results = []
                nudges: list[str] = []
                for tb in tool_use_blocks:
                    # Loop nudge — flag identical repeated calls (same tool + args).
                    # Polling-style tools (OOB listener, job/shell checks) are exempt.
                    if nudge_threshold and tb.name not in nudge_exempt:
                        sig = _call_sig(tb.name, tb.input)
                        call_counts[sig] = call_counts.get(sig, 0) + 1
                        if call_counts[sig] >= nudge_threshold and sig not in nudged:
                            nudged.add(sig)
                            nudges.append(f"{tb.name} (x{call_counts[sig]})")

                    # Register any secret carried in this call's inputs BEFORE any
                    # emit/log in this iteration, so it is masked from first sight.
                    self._register_input_secrets(tb.input, tb.name)
                    debug_capture.log_command(agent.name, _turn, tb.name, tb.input)

                    # ── intercepted tools ──────────────────────────────────────
                    if tb.name == "annotate_finding":
                        result = self._handle_annotation(tb.input, run, target, all_findings)
                        self._save_run(run)
                        if self.state:
                            self.state.note_progress()   # banked a result → reset grind streak
                            if tb.input.get("verified"):
                                # a verified finding lands the foothold on the record
                                self.state.note_foothold_banked()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "queue_followup":
                        result = self._handle_followup(tb.input, agent.name)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_plan":
                        result = self._handle_record_plan(tb.input, agent.name)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "register_surface":
                        result = self._handle_register_surface(tb.input, agent.name)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name in ("record_identity", "record_credential"):
                        result = self._handle_record_identity(tb.input, agent.name)
                        if self.state:
                            self.state.note_progress()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "merge_identity":
                        result = self._handle_merge_identity(tb.input, agent.name)
                        if self.state and result.get("merged"):
                            self.state.note_progress()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_service":
                        result = self._handle_record_service(tb.input, agent.name)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_fact":
                        result = self._handle_record_fact(tb.input)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_ioc":
                        result = self._handle_record_ioc(tb.input)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_flag":
                        result = self._handle_record_flag(tb.input, agent.name)
                        if self.state:
                            self.state.note_progress()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_hypothesis":
                        result = self._handle_record_hypothesis(tb.input)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "record_coverage":
                        result = self._handle_record_coverage(tb.input)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "write_report":
                        result = self._handle_write_report(tb.input, run)
                        self._save_run(run)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "conclude_engagement":
                        reason = (tb.input.get("reason") or "objective achieved").strip()
                        # pentest/redteam: auto-convert to achievement, don't halt
                        if self._active_persona in ("redteam", "pentest"):
                            ach_result = self._handle_record_achievement(
                                {"capability": "objective", "description": reason,
                                 "scope": tb.input.get("scope", ""),
                                 "finding_ids": tb.input.get("finding_ids", [])},
                                agent.name)
                            tool_results.append({
                                "type":        "tool_result",
                                "tool_use_id": tb.id,
                                "content":     json.dumps({
                                    "concluded": False,
                                    "converted_to_achievement": True,
                                    "achievement": ach_result,
                                    "note": "Achievement recorded. Engagement continues — cover remaining attack surface.",
                                }),
                            })
                            continue
                        # CTF: only conclude once the root/admin flag has been captured.
                        if self._active_persona == "pentest-ctf" and self.state:
                            if not self.state.flags:
                                _deny_msg = ("Conclusion denied — no flag has been captured yet. "
                                             "Continue exploitation until the root flag is obtained.")
                            elif not self.state.has_root_flag():
                                _deny_msg = ("Conclusion denied — only a user flag has been captured. "
                                             "Continue privilege escalation to obtain the root flag.")
                            else:
                                _deny_msg = None
                            if _deny_msg:
                                tool_results.append({
                                    "type":        "tool_result",
                                    "tool_use_id": tb.id,
                                    "content":     json.dumps({
                                        "concluded": False,
                                        "reason":    _deny_msg,
                                    }),
                                })
                                continue
                        if self.state:
                            self.state.concluded = reason
                        self._print(f"\n[bold green]■ Engagement concluded:[/bold green] {reason}")
                        self._emit("engagement_concluded", reason=reason)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps({"concluded": True, "reason": reason}),
                        })
                        continue

                    if tb.name == "record_achievement":
                        result = self._handle_record_achievement(tb.input, agent.name)
                        if self.state:
                            self.state.note_progress()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name in ("grep_artifact", "read_artifact"):
                        result = self._handle_artifact_query(tb.name, tb.input)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(self._cap_artifact_view(result)),
                        })
                        continue

                    if tb.name in ("start_listener", "shell_exec", "list_shells", "record_persistence"):
                        result = self._handle_foothold(tb.name, tb.input, agent.name)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(self._offload_for_llm(result, tb.name)),
                        })
                        continue

                    # ── web-research OPSEC scrub: never leak target specifics off-box ──
                    if tb.name in _WEB_TOOLS:
                        blocked = self._web_research_block(tb.input)
                        if blocked:
                            self._print(f"  [yellow]⛔ {tb.name} blocked — {blocked}[/yellow]")
                            self._emit("web_blocked", name=tb.name, reason=blocked)
                            tool_results.append({
                                "type": "tool_result", "tool_use_id": tb.id,
                                "content": json.dumps({
                                    "error": f"Refused: {blocked}. {tb.name} is for GENERAL "
                                             "product/technology/CVE research only — never send a "
                                             "target IP, hostname, credential, or captured data to "
                                             "a third-party search. Rephrase with generic tech terms.",
                                }),
                            })
                            continue

                    # ── auth short-circuit: don't retry creds already known to fail ──
                    if self.state and tb.name in _AUTH_TOOLS:
                        af = _auth_fields(tb.name, tb.input)
                        if af and self.state.auth_attempted(af[0], af[1], af[3], af[4], af[2]) == "fail":
                            self._print(f"  [dim]↩ {tb.name} skipped — these creds already failed[/dim]")
                            tool_results.append({
                                "type": "tool_result", "tool_use_id": tb.id,
                                "content": json.dumps({
                                    "skipped": True,
                                    "note": f"{af[3] or ''}:*** already failed against {af[0]}@{af[1]} — not retried. Use different credentials.",
                                }),
                            })
                            continue

                    if tb.name == "check_jobs":
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps({"jobs": self._jobs.snapshot()}),
                        })
                        continue

                    if tb.name == "wait":
                        result = _wait_fn(**tb.input)
                        self._print(f"  [dim]⏳ {result.get('note', 'waited')}[/dim]")
                        self._emit("tool_done", name="wait", command_str=None,
                                   summary=result.get("note", ""), inputs=tb.input, output=result)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),
                        })
                        continue

                    if tb.name == "list_scripts":
                        if self.state:
                            self.state.note_listscripts()
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(self._handle_list_scripts(tb.input)),
                        })
                        continue

                    if tb.name == "load_playbook":
                        result = _load_playbook_fn(tb.input.get("names", []))
                        names = ", ".join(result.get("loaded", [])) or "—"
                        self._print(f"  [magenta]▣ playbook loaded:[/magenta] {names}")
                        self._emit("playbook_loaded", names=result.get("loaded", []))
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(result),   # whole — not offloaded
                        })
                        continue

                    # `background` is an orchestrator-level control flag, not a tool
                    # argument — strip it before the tool ever sees it.
                    inputs = dict(tb.input)
                    want_bg = (bool(inputs.pop("background", False))
                               or tb.name in _ALWAYS_BACKGROUND
                               or _shelled_long_runner(tb.name, inputs))

                    # ── scope gate (hard-block out-of-scope targets) ───────────
                    scope_reason = self._scope_block(tb.name, inputs)
                    if scope_reason:
                        self._print(f"\n[red]⛔ {tb.name}[/red]  blocked — out of scope")
                        self._emit("tool_blocked", name=tb.name, reason=scope_reason)
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps({"error": scope_reason, "blocked": True}),
                            "is_error":    True,
                        })
                        continue

                    # ── scan cache check ───────────────────────────────────────
                    if self.state:
                        cached = self.state.check_cache(tb.name, inputs)
                        if cached:
                            summary = cached.get("summary", "cached")
                            self._print(f"\n[dim]↩ {tb.name}[/dim]  [dim]cache hit — {summary}[/dim]")
                            self._emit("tool_cached", name=tb.name, summary=summary)
                            # Return the full cached result so later agents are not
                            # starved of detail the original caller received.
                            cached_result = {"_cached": True, "summary": summary,
                                             "result": cached.get("result",
                                                                  cached.get("truncated_output", ""))}
                            tool_results.append({
                                "type":        "tool_result",
                                "tool_use_id": tb.id,
                                "content":     json.dumps(self._offload_for_llm(cached_result, tb.name)),
                            })
                            continue

                    # ── background job ─────────────────────────────────────────
                    if want_bg:
                        try:
                            tool = self.tools.get(tb.name)
                        except KeyError as e:
                            tool_results.append({"type": "tool_result", "tool_use_id": tb.id,
                                                 "content": f"Error: {e}", "is_error": True})
                            continue
                        job = self._jobs.start(
                            tb.name, inputs,
                            lambda t=tool, i=inputs: t.execute(**i),
                        )
                        self._print(f"\n[magenta]⏗ {tb.name}[/magenta]  started in background (job {job.id})")
                        self._emit("job_started", name=tb.name, job_id=job.id, inputs=self._redact_obj(inputs))
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps({
                                "_job_id": job.id, "status": "running",
                                "note": (f"{tb.name} started in the background (job {job.id}). Its result "
                                         "will be delivered to you automatically when it finishes — keep "
                                         "working on other things. You can call check_jobs to see status."),
                            }),
                        })
                        continue

                    # ── high-impact tool gate ─────────────────────────────────
                    if tb.name in _HIGH_IMPACT_TOOLS:
                        from core.config import get as cfg_get
                        if cfg_get("tool_gate", "autonomous") == "gated":
                            if self._tool_confirm_cb is None:
                                self._print(
                                    f"[yellow]  ⚠ {tb.name} is high-impact — "
                                    "gate=gated but no confirm hook; skipping.[/yellow]"
                                )
                                tool_results.append({
                                    "type": "tool_result", "tool_use_id": tb.id,
                                    "content": json.dumps({
                                        "skipped": True,
                                        "reason": f"{tb.name} requires operator approval (gate=gated) but no approval channel is available",
                                    }),
                                })
                                continue
                            ans = self._tool_confirm_cb(tb.name, inputs)
                            if ans not in ("y", "a"):
                                self._print(f"[yellow]  ✗ {tb.name} denied by operator[/yellow]")
                                tool_results.append({
                                    "type": "tool_result", "tool_use_id": tb.id,
                                    "content": json.dumps({"skipped": True, "reason": "denied by operator"}),
                                })
                                continue

                    # ── fail-loop detection: skip if the same call failed N times ──
                    _cur_sig = _call_sig(tb.name, inputs)
                    if (len(_fail_sigs) >= _FAIL_LOOP_LIMIT
                            and all(s == _cur_sig for s in _fail_sigs[-_FAIL_LOOP_LIMIT:])):
                        self._print(f"  [yellow]⛔ {tb.name} skipped — {_FAIL_LOOP_LIMIT} identical failures[/yellow]")
                        self._emit("fail_loop_skip", name=tb.name)
                        tool_results.append({
                            "type": "tool_result", "tool_use_id": tb.id,
                            "content": json.dumps({
                                "skipped": True,
                                "reason": f"{tb.name} failed identically {_FAIL_LOOP_LIMIT} times in a row. "
                                          "The approach is broken — change the tool, target, or technique.",
                            }),
                        })
                        continue

                    # ── normal tool dispatch ───────────────────────────────────
                    safe_inputs = self._redact_obj(inputs)
                    inputs_preview = json.dumps(safe_inputs)[:120]
                    self._print(f"\n[cyan]→ {tb.name}[/cyan]  {inputs_preview}")
                    self._emit("tool_start", name=tb.name, inputs=safe_inputs)

                    tc = ToolCall(id=tb.id, tool_name=tb.name, inputs=inputs)

                    try:
                        tool   = self.tools.get(tb.name)
                        # Bind so any process this tool spawns registers as a
                        # foreground process (job_id=None) and /abort can kill it.
                        with proc_bind(self._procs, None, tb.name):
                            result = tool.execute(**inputs)
                        # Full `result` is used below (state, cache, LLM view); the
                        # copy persisted on the run record is capped to bound JSON size.
                        tc.output = _cap_for_persist(result)

                        if isinstance(result, dict) and "_command" in result:
                            tc.command_str = self._redact_secrets(_redact_command(result["_command"]))

                        summary = _result_summary(tb.name, result)
                        self._print(f"[green]  ✓[/green] {summary}")
                        # Emit the capped copy, not raw `result` — a huge field (e.g. a
                        # whole-file OOB exfil body) would otherwise ride the event to the
                        # TUI and session log and freeze the UI. Full output is offloaded
                        # to an artifact below (read_artifact).
                        self._emit("tool_done", name=tb.name,
                                   command_str=tc.command_str, summary=summary,
                                   inputs=inputs, output=tc.output)

                        # Auth ledger — record success/fail so the same credential
                        # is not tried again (works even when the tool "errored").
                        if self.state and tb.name in _AUTH_TOOLS:
                            af = _auth_fields(tb.name, inputs)
                            res = _auth_result(tb.name, result)
                            if af and res:
                                self.state.record_auth_attempt(af[0], af[1], af[3], af[4],
                                                               res, af[2], agent.name)

                        # Update engagement state
                        if self.state and isinstance(result, dict) and "error" not in result:
                            self.state.log_tool(
                                agent=agent.name,
                                tool_name=tb.name,
                                command=tc.command_str,
                                summary=summary,
                                result=result,
                            )
                            self.state.store_cache(tb.name, inputs, result, summary)
                            self.state.ingest_tool_result(tb.name, result, source_agent=agent.name)
                            # Record ad-hoc scripts so list_scripts can offer them for reuse.
                            if tb.name == "run_script" and result.get("script_file"):
                                self.state.add_script(result.get("purpose", ""),
                                                      result["script_file"],
                                                      inputs.get("language", ""))
                            # A pivot's internal service isn't in _emit_state_update — push it
                            # as a live 'service' event so it lands on the board immediately.
                            if tb.name == "port_forward":
                                self._emit_forward_service(result)
                            self._emit_state_update()

                        # Confirmed code execution via a blind channel (no live shell
                        # object to key off) — arm the foothold-banking nudge. Cheap:
                        # only until exec is first confirmed, only for command-execution
                        # channels, on a capped serialization.
                        if (self.state and not self.state.exec_confirmed()
                                and tb.name in _EXEC_CHANNEL_TOOLS
                                and isinstance(result, dict) and _result_shows_exec(result)):
                            self.state.note_exec_confirmed()
                            _harvest_due = True

                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     json.dumps(self._offload_for_llm(result, tb.name)),
                        })
                        # Fail-loop: record failures, clear streak on clean success
                        if isinstance(result, dict) and result.get("error"):
                            _fail_sigs.append(_call_sig(tb.name, inputs))
                            del _fail_sigs[:-_FAIL_SIGS_CAP]
                        else:
                            _fail_sigs.clear()
                    except Exception as e:
                        _fail_sigs.append(_call_sig(tb.name, inputs))
                        del _fail_sigs[:-_FAIL_SIGS_CAP]
                        tc.error = str(e)
                        self._print(f"[red]  ✗ {e}[/red]")
                        self._emit("tool_error", name=tb.name, error=str(e))
                        tool_results.append({
                            "type":        "tool_result",
                            "tool_use_id": tb.id,
                            "content":     f"Error: {e}",
                            "is_error":    True,
                        })

                    run.tool_calls.append(tc)

                    # Channel-fact reconnection hint: when a tool fails with a
                    # connection error after exec was previously confirmed, the
                    # target likely reset. Remind the agent to use recorded channel
                    # facts for reconnection rather than re-deriving access.
                    if (tc.error and self.state and self.state.exec_confirmed()
                            and self.state.operational_facts):
                        err_lower = tc.error.lower()
                        if any(sig in err_lower for sig in (
                            "connection refused", "connection reset", "timed out",
                            "timeout", "no route", "network unreachable",
                            "broken pipe", "connection closed",
                        )):
                            channel_facts = [f for f in self.state.operational_facts
                                             if f.kind == "channel" and f.status != "retracted"]
                            if channel_facts:
                                facts_text = "; ".join(f.statement[:80] for f in channel_facts[-3:])
                                tool_results.append({
                                    "type": "text",
                                    "text": (
                                        "[Engine notice: connection failed on a service you previously "
                                        "accessed — the target may have reset. Before re-deriving access "
                                        f"from scratch, use your recorded channel facts to reconnect: "
                                        f"{facts_text}]"
                                    ),
                                })

                    # Progress tracking for the pivot (per-run) and grind/reuse
                    # (engagement-level) nudges. list_scripts and the record_* tools
                    # are intercepted earlier, so they update state in their handlers.
                    if tb.name == "run_script" and self.state:
                        self.state.note_script_call()
                    if _is_unproductive(tb.name, tc.output, tc.error):
                        fail_streak += 1
                    else:
                        fail_streak = 0

                # Inject any operator interrupts that arrived during tool execution
                interrupts = self._drain_interrupts()
                if interrupts:
                    for msg in interrupts:
                        self._print(f"\n[bold magenta]⚡ Operator:[/bold magenta] {msg}")
                        self._emit("operator_interrupt", message=msg)
                    tool_results.append({
                        "type": "text",
                        "text": "\n".join(f"[Operator]: {m}" for m in interrupts),
                    })

                # Loop nudge — a soft redirect, not a kill. The agent keeps control;
                # it's just told it's repeating itself and should change approach.
                if nudges:
                    detail = ", ".join(nudges)
                    self._print(f"  [yellow]↻ nudge — repeated call(s): {detail}[/yellow]")
                    self._emit("loop_nudge", detail=detail)
                    tool_results.append({
                        "type": "text",
                        "text": (
                            f"[Engine notice: you've repeated identical tool call(s) — {detail} — "
                            "without new results. Don't run the same call again. Change the tool, "
                            "arguments, target, or approach; or if this line is a dead end, move on "
                            "or conclude it.]"
                        ),
                    })

                # Pivot nudge — a run of failed/empty results means a dead end. This
                # is the semantic loop the exact-match nudge can't see (each retry is
                # a slightly different script/payload). Fires at the threshold and
                # again each time it's crossed anew while the streak persists.
                if pivot_after and fail_streak and fail_streak % pivot_after == 0:
                    self._print(f"  [yellow]⇄ pivot nudge — {fail_streak} failures in a row[/yellow]")
                    self._emit("pivot_nudge", failures=fail_streak)
                    tool_results.append({
                        "type": "text",
                        "text": (
                            f"[Engine notice: {fail_streak} tool calls in a row have failed or "
                            "returned nothing useful. Re-running variations of the same approach is "
                            "not progress — you are likely on a dead end. STOP and step back: bank "
                            "what you have already confirmed now (annotate_finding / record_identity "
                            "/ record_flag), then either try a fundamentally different approach or "
                            "move on. Do not keep tweaking the same payload/script.]"
                        ),
                    })

                # Grind nudge (engagement-level) — many scripts run across the whole
                # engagement with NO new banked result is a no-progress dead end (the
                # 100+ decrypt-loop pattern), even when each script exits cleanly.
                if self.state:
                    grind_n = self.state.grind_nudge_due(grind_threshold)
                    if grind_n:
                        self._print(f"  [yellow]⌀ grind nudge — {grind_n} scripts, nothing banked[/yellow]")
                        self._emit("grind_nudge", scripts=grind_n)
                        tool_results.append({
                            "type": "text",
                            "text": (
                                f"[Engine notice: {grind_n} scripts have run across this engagement "
                                "without banking a single new finding, credential, or flag. That is a "
                                "no-progress grind — you are almost certainly repeating a dead end (e.g. "
                                "retrying the same decryption or exploit with small tweaks). STOP: bank "
                                "anything already proven (annotate_finding / record_identity / "
                                "record_flag), then switch to a fundamentally different approach or move "
                                "on. Tweaking the same thing again is not progress.]"
                            ),
                        })

                    # Reuse nudge (engagement-level) — heavy run_script use, list_scripts
                    # never consulted → near-duplicates piling up.
                    reuse_n = self.state.reuse_nudge_due(reuse_threshold)
                    if reuse_n:
                        self._print(f"  [yellow]♻ reuse nudge — {reuse_n} scripts, list_scripts unused[/yellow]")
                        self._emit("reuse_nudge", scripts=reuse_n)
                        tool_results.append({
                            "type": "text",
                            "text": (
                                f"[Engine notice: {reuse_n} scripts have been written this engagement and "
                                "list_scripts has never been called. You are very likely rewriting "
                                "near-duplicates. Call list_scripts to reuse or adapt one, and fix a "
                                "working script rather than re-authoring it.]"
                            ),
                        })

                    # Foothold-banking nudge (engagement-level) — code execution has
                    # been proven but no verified finding has been banked since. The
                    # foothold is the headline finding; an unrecorded one means a run
                    # can end mid-privesc with $0 of evidence to show for the exec.
                    bank_n = self.state.foothold_bank_due(foothold_bank_after)
                    if bank_n:
                        self._print("  [yellow]🏴 foothold nudge — exec confirmed, nothing banked[/yellow]")
                        self._emit("foothold_nudge", turns=bank_n)
                        tool_results.append({
                            "type": "text",
                            "text": (
                                "[Engine notice: code execution on the target has been CONFIRMED but you "
                                "have not banked it. The foothold is the headline finding — everything "
                                "after builds on it, and this run can hit its turn cap mid-privesc with "
                                "nothing recorded. Call annotate_finding for the code-execution/access NOW "
                                "— verified=true, with the command and its output as evidence — before "
                                "continuing. Put any credentials in record_identity, not the finding.]"
                            ),
                        })

                    # Capitalize-on-exec nudge (engagement-level) — exec is proven but
                    # nothing has been pulled from it. Pushes value extraction with the
                    # primitive already in hand; cleared by looted creds/flags or a stable
                    # channel — NOT by chasing a prettier shell. Re-fires until something
                    # lands. (A live run got RCE then burned ~25 min breaking a working
                    # exploit to plant an SSH key, looting nothing.)
                    cap_n = self.state.capitalize_due(cap_after, cap_repeat)
                    if cap_n:
                        self._print("  [yellow]💰 capitalize nudge — exec confirmed, nothing extracted[/yellow]")
                        self._emit("capitalize_nudge", turns=cap_n)
                        tool_results.append({
                            "type": "text",
                            "text": (
                                "[Engine notice: you have CODE EXECUTION but have not pulled anything from it "
                                "yet. Use the primitive you ALREADY have to grab immediate wins NOW — `id`/"
                                "`sudo -l`, the user flag, readable creds/config, SUID/cron/writable-path "
                                "privesc vectors — and record them (record_identity / record_flag / "
                                "annotate_finding). A one-shot/blind primitive is fine for this; you do NOT "
                                "need a full shell to read files. Stabilize into a shell (reverse shell / SSH "
                                "key) only if sustained interactive work needs it — and never break a working "
                                "exploit chasing a prettier channel. If a command fails where a simple one "
                                "worked, the channel mangled its spaces/quotes — keep the format that worked "
                                "and change only the command.]"
                            ),
                        })

                if _harvest_due:
                    _harvest_due = False
                    self._print("  [yellow]🔑 credential harvest — exec just confirmed[/yellow]")
                    self._emit("harvest_nudge")
                    tool_results.append({
                        "type": "text",
                        "text": (
                            "[Engine notice: CODE EXECUTION just confirmed. Before chasing "
                            "privilege escalation, sweep for credentials NOW:\n"
                            "1. Config files — web app configs (DB connection strings, API keys), "
                            "service configs under /etc/, .env files\n"
                            "2. History & cached creds — .bash_history, .mysql_history, SSH keys, "
                            "Kerberos keytabs/ccache\n"
                            "3. Process & environment — /proc/self/environ, running processes with "
                            "creds in arguments\n"
                            "4. Local databases — extract connection string and query user/credential "
                            "tables directly\n"
                            "5. NSS/PAM backends — if libnss_pgsql.so or libnss_ldap.so exist, their "
                            "config files contain database credentials\n"
                            "Record every credential with record_identity and every access path with "
                            "record_fact(kind='channel'). These feed the next agent's decisions.]"
                        ),
                    })

                if (not _facts_nudged
                        and self.state and self.state.exec_confirmed()
                        and (self.state.identities or run.findings)
                        and not self.state.operational_facts):
                    _facts_nudged = True
                    self._print("  [yellow]📝 facts nudge — findings recorded but no operational facts[/yellow]")
                    self._emit("facts_nudge")
                    tool_results.append({
                        "type": "text",
                        "text": (
                            "[Engine notice: you have recorded credentials or findings but ZERO "
                            "operational facts. Use record_fact to capture:\n"
                            "- kind='channel': access paths you have confirmed (e.g. 'SSH as root "
                            "via key on 10.10.x.x:22', 'web shell at /uploads/cmd.php')\n"
                            "- kind='target': target properties that shape your approach (e.g. "
                            "'OS is Ubuntu 22.04', 'AppArmor enforcing', 'docker container')\n"
                            "These facts are inherited by the next agent and directly influence "
                            "routing decisions. Without them, the next agent starts blind.]"
                        ),
                    })

                messages.append({"role": "user", "content": tool_results})

                # Progress accounting for the sliding budget: did this turn bank
                # anything real? If so, reset the no-progress counter so a working
                # exploit chain keeps its budget; otherwise spend one turn of it.
                fp = self._progress_fingerprint(run)
                if self._forward_progress(fp, last_progress_fp):
                    no_progress_turns = 0
                    _technique_tools_per_turn.clear()
                    _technique_nudge_count = 0
                    _technique_last_cluster = set()
                    _technique_last_nudge_turn = 0
                else:
                    no_progress_turns += 1

                # Technique stagnation: track tool names used each no-progress turn.
                # When the same cluster of tools keeps appearing without any banked
                # result, the agent is stuck on one approach with different arguments.
                _SHELL_TOOLS = {"ssh_exec", "shell_exec"}
                if no_progress_turns > 0:
                    turn_tools: set[str] = set()
                    for tb in tool_use_blocks:
                        if tb.name in self._HANDOFF_SKIP_TOOLS:
                            continue
                        if tb.name in _SHELL_TOOLS:
                            cmd = (tb.input.get("command") or "") if isinstance(tb.input, dict) else ""
                            prefix = cmd.strip().split()[0].split("/")[-1] if cmd.strip() else ""
                            turn_tools.add(f"{tb.name}:{prefix}" if prefix else tb.name)
                        else:
                            turn_tools.add(tb.name)
                    if turn_tools:
                        _technique_tools_per_turn.append(turn_tools)
                    if (technique_stagnation_after
                            and no_progress_turns >= technique_stagnation_after
                            and len(_technique_tools_per_turn) >= technique_stagnation_after):
                        window = _technique_tools_per_turn[-technique_stagnation_after:]
                        common = set.intersection(*window) if window else set()
                        all_seen = set.union(*window) if window else set()
                        if common and len(common) / max(len(all_seen), 1) > 0.4:
                            turns_since_last = no_progress_turns - _technique_last_nudge_turn
                            if _technique_nudge_count > 0 and turns_since_last < 3:
                                pass  # cooldown — give the agent turns to change behavior
                            else:
                                stuck_tools = ", ".join(sorted(common)[:5])
                                _returning = bool(common & _technique_last_cluster)
                                _technique_last_cluster = common
                                _technique_nudge_count += 1
                                _technique_last_nudge_turn = no_progress_turns
                                tier = _technique_nudge_count
                                self._print(f"  [yellow]⚠ technique stagnation (tier {tier}) — {no_progress_turns} turns on {stuck_tools}[/yellow]")
                                self._emit("technique_stagnation", turns=no_progress_turns, tools=stuck_tools, tier=tier)
                                if tier == 1:
                                    _inject_into_last_user_msg(messages, (
                                        f"[Engine notice: you have spent {no_progress_turns} turns using "
                                        f"{stuck_tools} without banking a single new finding, credential, or "
                                        "flag. You are stuck on the same technique — the problem is the "
                                        "APPROACH, not the parameters. STOP this line of attack. Step back and "
                                        "choose a fundamentally different escalation path: a different "
                                        "vulnerability class, a different service, or a different target. "
                                        "Check the coverage frontier for untested categories and open "
                                        "hypotheses for alternative theories.]"
                                    ))
                                elif tier == 2 or _returning:
                                    _inject_into_last_user_msg(messages, (
                                        f"[Engine notice — ESCALATED: this is the {'SECOND' if tier == 2 else 'REPEATED'} "
                                        f"stagnation warning on {stuck_tools}. You were told to STOP this line of "
                                        "attack and you returned to it. The technique is NOT WORKING. "
                                        "Exhaust this lead NOW — record what you have proven, mark it "
                                        "refuted or exhausted, and move to a completely different lead. "
                                        "Do not revisit this tool cluster again without new information "
                                        "(a new credential, a new vulnerability, a new access level).]"
                                    ))
                                else:
                                    _inject_into_last_user_msg(messages, (
                                        f"[Engine notice — FINAL WARNING: {tier} stagnation warnings on the same "
                                        f"approach ({stuck_tools}). This is a dead end. Record what you have, "
                                        "conclude this lead as exhausted, and move on immediately.]"
                                    ))

                last_progress_fp = fp

            else:
                # Reached only when extend-on-progress is OFF (range-bounded loop).
                self._print("[yellow]Max turns reached — stopping.[/yellow]")
                run.status = "max_turns"
                self._emit("agent_done", agent=run.agent, status=run.status,
                           findings_count=len(run.findings), cost=run.estimated_cost_usd,
                           max_turns=max_turns)
                return run

            if run.status not in ("concluded", "aborted"):
                run.status = "complete"

        except APIAccountLimitError as e:
            run.status = "account_limit"
            self._emit("error", error_type="account_limit", message=str(e),
                       agent=run.agent, turn=_turn)
            raise  # let the pipeline handle messaging + resume

        except APIAuthError as e:
            run.status = "auth_failed"
            self._emit("error", error_type="auth_failed", message=str(e),
                       agent=run.agent, turn=_turn)
            raise  # let the pipeline handle messaging

        except ModelRefusalError as e:
            run.status = "refused"
            self._emit("error", error_type="model_refused", message=str(e),
                       agent=run.agent, turn=_turn)
            raise  # let the pipeline halt + tell the operator, not silently re-pick

        except Exception as e:
            run.status = "failed"
            self._print(f"[red]Engagement failed: {e}[/red]")
            raise

        finally:
            run.end_time = now_local()
            # When the run never produced a tool-free close-out (turn cap, conclude,
            # error), don't hand off a bare scrap of reasoning — synthesize a real
            # handoff from what the run actually DID (findings, recent meaningful
            # actions, live shells) so the next agent inherits the thread instead of
            # a stub. A clean text close-out (run.summary already set) is kept as-is.
            if not run.summary:
                run.summary = self._synthesize_handoff(run, last_text)
            if run.summary:
                # Mask any recorded secret the agent slipped into prose — the next
                # agent reads real creds from the Credentials section, and this keeps
                # the operator-facing saved run clean.
                run.summary = self._redact_secrets(run.summary)
            if self.state and run.summary:
                self.state.add_handoff(agent.name, run.summary)
            self._save_run(run)

        self._print_summary(run)
        return run

    # ── intercepted tool handlers ─────────────────────────────────────────────

    _DEDUP_NOTE = (
        "current_findings lists every finding recorded so far this engagement. Before you "
        "annotate a NEW finding, check it: if this issue is already there — even worded "
        "differently — do NOT create a second one; call annotate_finding again with that "
        "finding's finding_id to refine/verify it instead. One issue = one finding."
    )

    def _findings_digest(self, run: EngagementRun,
                         all_findings: Optional[list] = None) -> list[dict]:
        """Compact list of all findings so far (id/title/severity/verified). Returned
        from every annotate_finding call so the agent can self-dedup — the start-of-run
        context block is not refreshed mid-run, so this is its live view."""
        seen: dict = {}
        for f in list(run.findings) + list(all_findings or []):
            if f.id not in seen:
                seen[f.id] = {"id": f.id, "title": f.title,
                              "severity": f.severity, "verified": f.verified}
        return list(seen.values())

    def _handle_annotation(self, inputs: dict, run: EngagementRun, target: str,
                           all_findings: Optional[list] = None) -> dict:
        finding_id = inputs.get("finding_id")

        # Update existing finding — search this run first, then prior runs
        if finding_id:
            existing = next((f for f in run.findings if f.id == finding_id), None)
            if not existing and all_findings:
                existing = next((f for f in all_findings if f.id == finding_id), None)
            if not existing:
                return {"status": "error", "message": f"finding_id {finding_id!r} not found"}
            if inputs.get("verified") is not None:
                existing.verified = inputs["verified"]
            if inputs.get("severity"):
                existing.severity = inputs["severity"]
            if inputs.get("description"):
                existing.description = self._redact_secrets(inputs["description"])
            if inputs.get("evidence"):
                existing.evidence.update(self._redact_obj(_as_evidence_dict(inputs["evidence"])))
            self._apply_enrichment(existing, inputs)
            status = "confirmed" if existing.verified else "updated"
            color  = SEV_COLOR.get(existing.severity, "white")
            tag    = "[CONFIRMED]" if existing.verified else "[updated]"
            self._print(f"  [{color}]{tag}[/{color}] [{existing.severity.upper()}] {existing.title}")
            self._emit_annotation(existing)
            self._persist("upsert_finding", existing)
            return {"status": status, "finding_id": existing.id}

        # Deduplication — check against current run AND cross-agent findings
        # from prior runs in this pipeline (all_findings).
        all_existing = list(run.findings)
        if all_findings:
            seen_ids = {f.id for f in all_existing}
            all_existing += [f for f in all_findings if f.id not in seen_ids]
        title = self._redact_secrets(inputs.get("title", "Untitled"))
        ann_target = inputs.get("target", target)
        if _is_loopback_host(ann_target):
            return {"status": "error", "message": _LOOPBACK_HINT}

        if self.state:
            duplicate = self.state.find_duplicate(
                title, ann_target, all_existing, new_type=inputs.get("type"))
        else:
            duplicate = None

        if duplicate:
            # Update the existing one instead of creating a new one
            if inputs.get("verified") and not duplicate.verified:
                duplicate.verified = True
            if inputs.get("evidence"):
                duplicate.evidence.update(self._redact_obj(_as_evidence_dict(inputs["evidence"])))
            self._apply_enrichment(duplicate, inputs)
            self._print(f"  [dim][dedup][/dim] [{duplicate.severity.upper()}] {duplicate.title}")
            self._emit_annotation(duplicate)
            return {"status": "deduplicated", "finding_id": duplicate.id,
                    "note": f"Merged into existing finding {duplicate.id!r} ({duplicate.title!r}) — it was the same issue.",
                    "current_findings": self._findings_digest(run, all_findings)}

        finding = Finding(
            type=inputs.get("type", "recon"),
            severity=inputs.get("severity", "info"),
            title=title,
            description=self._redact_secrets(inputs.get("description", "")),
            target=ann_target,
            evidence=self._redact_obj(_as_evidence_dict(inputs.get("evidence", {}))),
            verified=inputs.get("verified", False),
        )
        self._apply_enrichment(finding, inputs)
        run.findings.append(finding)
        self._persist("upsert_finding", finding)

        color = SEV_COLOR.get(finding.severity, "white")
        tag   = "[potential]" if not finding.verified else "[CONFIRMED]"
        self._print(f"  [{color}]{tag}[/{color}] [{finding.severity.upper()}] {finding.title}")
        self._emit_annotation(finding)
        return {"status": "annotated", "finding_id": finding.id,
                "current_findings": self._findings_digest(run, all_findings),
                "note": self._DEDUP_NOTE}

    def _apply_enrichment(self, finding: Finding, inputs: dict) -> None:
        """Fold report-enrichment fields (cvss/impact/remediation) from an annotate_finding
        call onto the finding. Structured tool args, so this can't be lost to a truncated
        final blob the way the old ```json``` enrichment could."""
        cvss = _coerce_cvss(inputs.get("cvss"))
        if cvss:
            finding.cvss = cvss
        if inputs.get("impact"):
            finding.impact = self._redact_secrets(inputs["impact"])
        rem = inputs.get("remediation")
        if isinstance(rem, str):
            rem = [rem]
        if rem:
            finding.remediation = rem

    def _handle_write_report(self, inputs: dict, run: EngagementRun) -> dict:
        """Capture the report narrative from the write_report tool onto the run — the
        robust replacement for scraping it out of a final ```json``` blob."""
        exec_summary = (inputs.get("executive_summary") or "").strip()
        overview     = (inputs.get("technical_overview") or "").strip()
        if not exec_summary and not overview:
            return {"status": "error", "message": "executive_summary and technical_overview are both empty"}
        if exec_summary:
            run.executive_summary = self._redact_secrets(exec_summary)
        if overview:
            run.technical_overview = self._redact_secrets(overview)
        self._print("  [green][report][/green] narrative captured "
                    f"(exec {len(exec_summary)} ch, overview {len(overview)} ch)")
        return {"status": "recorded",
                "executive_summary_chars": len(exec_summary),
                "technical_overview_chars": len(overview)}

    def _emit_annotation(self, finding: Finding) -> None:
        """Emit a full annotation event so the UI can show live finding detail."""
        self._emit("annotation",
                   severity=finding.severity, title=finding.title,
                   verified=finding.verified, finding_id=finding.id,
                   ftype=finding.type, description=finding.description,
                   target=finding.target, evidence=finding.evidence)

    def _handle_followup(self, inputs: dict, source_agent: str) -> dict:
        agent_name = inputs.get("agent_name", "")
        target     = inputs.get("target", "")
        context    = inputs.get("context", "")

        if not agent_name or not target:
            return {"queued": False, "error": "agent_name and target are required"}

        if self.state:
            if not self.state.in_scope(target):
                self._print(f"  [yellow][followup][/yellow] {target} rejected — out of scope")
                self._emit("followup_rejected", agent_name=agent_name, target=target)
                return {
                    "queued": False,
                    "error": (
                        f"Target {target!r} is outside the engagement scope. "
                        "Do not pivot to it. If you believe it is in scope, annotate it "
                        "as a recon finding so the operator can expand scope (/scope add)."
                    ),
                }
            queued = self.state.request_followup(agent_name, target, context)
            msg = f"Queued {agent_name} on {target}" if queued else "Already queued"
            self._print(f"  [magenta][followup][/magenta] {msg}")
            self._emit("followup_queued", agent_name=agent_name, target=target, queued=queued)
            return {"queued": queued, "agent_name": agent_name, "target": target}

        return {"queued": False, "error": "No engagement state attached to orchestrator"}

    def _handle_record_plan(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        surface_id = inputs.get("surface_id", "")
        items      = inputs.get("items", []) or []
        if not surface_id:
            return {"recorded": False, "error": "surface_id is required"}
        plan = self.state.record_plan(
            surface_id, items, created_by=source_agent, notes=inputs.get("notes", ""),
        )
        self._print(f"  [magenta][plan][/magenta] {len(plan.items)} item(s) for {plan.surface_label or surface_id}")
        self._emit("plan_recorded", surface_id=surface_id,
                   surface_label=plan.surface_label, item_count=len(plan.items),
                   items=[i.model_dump() for i in plan.items])
        return {"recorded": True, "item_count": len(plan.items)}

    def _handle_register_surface(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"registered": False, "error": "No engagement state attached"}
        host = inputs.get("host", "")
        if not host:
            return {"registered": False, "error": "host is required"}
        if _is_loopback_host(host):
            return {"registered": False, "error": _LOOPBACK_HINT}
        surface = self.state.add_surface(
            host=host, service=inputs.get("service", ""), port=inputs.get("port"),
            component=inputs.get("component", ""), origin=inputs.get("origin", "deeper"),
            notes=inputs.get("notes", ""),
            parent_id=inputs.get("parent_id", ""),
            derived_from=inputs.get("derived_from", ""),
        )
        if surface is None:
            self._print(f"  [yellow][surface][/yellow] {host} rejected — out of scope")
            self._emit("surface_rejected", host=host)
            return {
                "registered": False,
                "error": f"{host!r} is out of scope. Annotate it as recon if it should be in scope.",
            }
        self._print(f"  [magenta][surface][/magenta] {surface.label}  ({surface.origin})")
        self._emit("surface_registered", surface_id=surface.id,
                   label=surface.label, origin=surface.origin)
        self._persist("upsert_surface", surface)
        return {"registered": True, "surface_id": surface.id, "label": surface.label}

    # ── large-output offloading ────────────────────────────────────────────────

    # ── background jobs ─────────────────────────────────────────────────────────

    @staticmethod
    def _inject_user_text(messages: list, text: str) -> None:
        """Append text to the last user message (or add one) — same pattern as
        operator interrupts, so role alternation stays valid."""
        if messages and messages[-1]["role"] == "user":
            last = messages[-1]["content"]
            if isinstance(last, list):
                last.append({"type": "text", "text": text})
            else:
                messages[-1]["content"] = last + "\n\n" + text
        else:
            messages.append({"role": "user", "content": text})

    def _ingest_job(self, job: Job, agent_name: str, run: Optional[EngagementRun]) -> str:
        """Handle a completed background job on the main thread: update state,
        cache, events, and return a summary string to inject into the agent."""
        name   = job.label
        result = job.result if isinstance(job.result, dict) else {}

        if job.status == "failed":
            self._print(f"\n[red]⏗ {name} job failed:[/red] {job.error}")
            self._emit("job_done", name=name, job_id=job.id, status="failed", error=job.error)
            return f"[Background job '{name}' (id {job.id}) FAILED: {job.error}]"

        summary = _result_summary(name, result)
        cmd = self._redact_secrets(_redact_command(result["_command"])) if result.get("_command") else None
        self._print(f"\n[magenta]⏗ {name}[/magenta]  done ({job.runtime_s:.0f}s) — {summary}")
        self._emit("job_done", name=name, job_id=job.id, status="done",
                   summary=summary, command_str=cmd, runtime=round(job.runtime_s, 1))

        if self.state and "error" not in result:
            self.state.log_tool(agent=agent_name, tool_name=name, command=cmd,
                                summary=summary, result=result)
            self.state.store_cache(name, job.inputs, result, summary)
            self.state.ingest_tool_result(name, result, source_agent=agent_name)
            self._emit_state_update()
            # hashcat/john recovered plaintext(s) — re-emit affected creds
            # (hash creds now with cleartext, or fallback password creds) so the
            # TUI refreshes + DB persists.
            if name in ("hashcat_crack", "john") and self.state:
                cracked_plains = {c.get("plaintext") for c in result.get("cracked", [])
                                  if c.get("plaintext")}
                for existing in self.state.identities:
                    emit = False
                    if existing.secret_type == "hash" and existing.secret:
                        emit = True
                    elif existing.secret_type == "password" and existing.secret in cracked_plains:
                        emit = True
                    if emit:
                        self._emit("credential",
                                   secret_type=existing.secret_type,
                                   username=existing.username or "",
                                   secret=existing.secret,
                                   secret_masked=existing.secret_masked,
                                   secret_format=existing.secret_format,
                                   secret_hash=existing.secret_hash,
                                   locations=list(existing.locations),
                                   realm=existing.realm,
                                   service=existing.service,
                                   verified=existing.verified)
                        self._persist("upsert_identity", existing)

        if run is not None:
            tc = ToolCall(id=f"job-{job.id}", tool_name=name, inputs=job.inputs)
            tc.output = _cap_for_persist(result)
            tc.command_str = cmd
            run.tool_calls.append(tc)

        llm_view = self._offload_for_llm(result, name)
        return (f"[Background job '{name}' (id {job.id}) finished — {summary}]\n"
                + json.dumps(llm_view)[:1500])

    def flush_jobs(self) -> None:
        """Fold outstanding background-job results into state before reporting. Waits at
        most `job_flush_timeout` seconds (a total budget) so a long/never-finishing crack
        can't hang the finish — stragglers keep running and are cleaned up at teardown."""
        from core.config import get as _get
        running = self._jobs.running()
        if running:
            timeout = _get("job_flush_timeout", 180)
            wait_txt = "indefinitely" if timeout is None else f"up to {int(timeout)}s"
            self._print(f"[dim]Waiting {wait_txt} on {len(running)} background job(s) before finishing…[/dim]")
            self._emit("jobs_flushing", count=len(running))
            self._jobs.wait_all(None if timeout is None else float(timeout))
        for job in self._jobs.poll_completed():
            self._ingest_job(job, "background", None)
        still = self._jobs.running()
        if still:
            labels = ", ".join(j.label for j in still) or "?"
            self._print(f"[yellow]{len(still)} background job(s) still running ({labels}) — "
                        f"not waiting further; the report reflects work up to now.[/yellow]")
            self._emit("jobs_flush_timeout", count=len(still))

    def _ui_state_sig(self) -> tuple:
        """A cheap fingerprint of everything the TUI panels render from a
        state_update (ports, surfaces, OS/hostnames, creds). Computed without
        pydantic serialization so the common 'nothing changed' case is fast."""
        st = self.state
        def g(o, k):
            return o.get(k) if isinstance(o, dict) else getattr(o, k, None)
        ports = tuple((g(p, "host"), g(p, "port"), g(p, "service"),
                       g(p, "product"), g(p, "version"), g(p, "hostname"))
                      for p in st.recon.open_ports)
        surfs = tuple((g(s, "host"), g(s, "port"), g(s, "service")) for s in st.surfaces)
        os_i  = tuple(sorted(st.recon.os_info.items()))
        hns   = tuple(sorted(st.recon.host_names.items()))
        creds = tuple((c.secret_type, c.username, c.realm, c.service,
                       c.secret_masked, tuple(c.locations), c.verified)
                      for c in st.identities)
        ls = getattr(st, "lead_store", None)
        leads = tuple((l.id, l.status) for l in ls.leads) if ls else ()
        return (ports, surfs, os_i, hns, creds, leads)

    def _emit_forward_service(self, result: dict) -> None:
        """Emit the internal service a port_forward exposed as a live 'service' event
        (ingest already recorded it; state services aren't in _emit_state_update)."""
        from core.engagement_state import internal_service_from_forward
        svc = internal_service_from_forward(result)
        if svc:
            self._emit("service", host=svc["host"], port=svc["port"], service="", app="",
                       version="", tech="", os="", hostname="", vhost="", bind=svc["bind"])

    def _emit_state_update(self) -> None:
        if not self.state:
            return
        # Skip when nothing the UI cares about changed — avoids re-serializing and
        # re-posting the whole state after every tool call (the TUI-freeze cause).
        sig = self._ui_state_sig()
        if sig == self._last_ui_state_sig:
            return
        self._last_ui_state_sig = sig
        self._emit("state_update",
                   recon=self.state.recon.model_dump(),
                   credentials=[c.model_dump() for c in self.state.identities],
                   surfaces=[s.model_dump() for s in self.state.surfaces],
                   leads=[l.model_dump() for l in getattr(getattr(self.state, "lead_store", None), "leads", []) if l.is_open])

    def _handle_list_scripts(self, inputs: dict) -> dict:
        if not self.state or not self.state.scripts:
            return {"scripts": [], "count": 0,
                    "note": "No scripts written yet this engagement."}
        try:
            limit = int(inputs.get("limit", 20) or 20)
        except (TypeError, ValueError):
            limit = 20
        out = []
        for s in reversed(self.state.scripts[-limit:]):   # newest first
            entry = {"purpose": s.get("purpose", ""), "language": s.get("language", ""),
                     "path": s.get("path", "")}
            try:
                txt = Path(s["path"]).read_text(encoding="utf-8", errors="replace")
                entry["preview"] = txt[:1500]
                if len(txt) > 1500:
                    entry["preview_truncated"] = True
            except Exception:
                entry["preview"] = "(script file no longer available)"
            out.append(entry)
        return {"scripts": out, "count": len(self.state.scripts),
                "note": "Reuse or adapt one of these instead of writing a near-duplicate."}

    def _handle_artifact_query(self, name: str, inputs: dict) -> dict:
        aid = inputs.get("artifact_id", "")
        if name == "grep_artifact":
            result = self._artifacts.grep(
                aid, inputs.get("pattern", ""),
                ignore_case=inputs.get("ignore_case", True),
                context=inputs.get("context", 0),
                max_matches=inputs.get("max_matches", 200),
                invert=inputs.get("invert", False),
            )
            sig = f"grep:{aid}:{inputs.get('pattern','')}"
        else:
            result = self._artifacts.read(
                aid, offset=inputs.get("offset", 0), limit=inputs.get("limit", 200),
            )
            sig = f"read:{aid}:{inputs.get('offset', 0)}:{inputs.get('limit', 200)}"
        # Re-read guard: pulling the IDENTICAL slice/grep back into context wastes a
        # turn and re-bills the same bytes. Flag it so the agent fetches something new
        # (a different window/pattern) or moves on, instead of re-reading on a loop.
        if isinstance(result, dict) and sig in self._artifact_views:
            result = dict(result)
            result["_already_viewed"] = (
                "You already pulled this exact slice earlier this run. Re-reading it "
                "adds nothing — use a different offset/limit or grep_artifact pattern "
                "to see something new, or act on what you have."
            )
        self._artifact_views.add(sig)
        return result

    def _cap_artifact_view(self, result):
        """Bound a read_artifact/grep_artifact result for the prompt by truncating its
        content IN PLACE — never re-offloading it to a new artifact. The agent
        explicitly asked to read this slice; storing it again and pointing back at it
        creates an infinite read→offload→read loop (this is what left the report agent
        spinning on artifacts and never synthesising)."""
        if not isinstance(result, dict):
            return result
        content = result.get("content")
        if isinstance(content, str) and len(content) > _ARTIFACT_VIEW_CAP:
            out = dict(result)
            out["content"] = content[:_ARTIFACT_VIEW_CAP]
            out["_truncated"] = (f"content truncated to {_ARTIFACT_VIEW_CAP} chars — read "
                                 "a smaller window with offset/limit, or use grep_artifact.")
            return out
        return result

    def _offload_for_llm(self, result, tool_name: str):
        """Return a context-safe view of a tool result.

        Oversized string fields are written to text artifacts (newlines intact,
        so grep_artifact works), and if the whole result is still too large it is
        offloaded wholesale. The original `result` object is never mutated — the
        full version continues to flow to the log, cache, and engagement state.
        """
        if not isinstance(result, dict):
            text = result if isinstance(result, str) else str(result)
            if len(text) <= _RESULT_OFFLOAD_CHARS:
                return result
            art = self._artifacts.store(text, label=tool_name)
            self._emit("artifact_stored", tool=tool_name, artifact_id=art["artifact_id"],
                       lines=art["lines"], bytes=art["bytes"])
            return {"_artifact_id": art["artifact_id"], "_artifact_lines": art["lines"],
                    "_note": "Output too large; stored as artifact. Use grep_artifact/read_artifact.",
                    "preview": _smart_preview(tool_name, text)}

        view = dict(result)
        for key, val in list(view.items()):
            if isinstance(val, str) and len(val) > _FIELD_OFFLOAD_CHARS:
                art = self._artifacts.store(val, label=f"{tool_name}_{key}")
                self._emit("artifact_stored", tool=tool_name, field=key,
                           artifact_id=art["artifact_id"], lines=art["lines"], bytes=art["bytes"])
                view[key] = (val[:1000] +
                             f"\n…[{art['lines']} lines total — artifact {art['artifact_id']}; "
                             f"grep_artifact/read_artifact to read the rest]")
                view[f"_{key}_artifact_id"] = art["artifact_id"]

        if len(json.dumps(view, default=str)) <= _RESULT_OFFLOAD_CHARS:
            return view

        # Whole result still too big — offload the JSON and return a compact stub.
        art = self._artifacts.store(json.dumps(result, indent=2, default=str),
                                    label=f"{tool_name}_result", ext="json")
        self._emit("artifact_stored", tool=tool_name, artifact_id=art["artifact_id"],
                   lines=art["lines"], bytes=art["bytes"])
        preview = _smart_preview(tool_name, result)
        stub = {"_artifact_id": art["artifact_id"], "_artifact_lines": art["lines"],
                "_note": "Result too large; full JSON stored as artifact. "
                         "Use grep_artifact/read_artifact.",
                "summary": _result_summary(tool_name, result),
                "preview": preview}
        for k, v in result.items():
            if isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) < 120):
                stub[k] = v
        return stub

    def _compact_messages(self, messages: list[dict], system: str,
                          model: str, keep_recent: int) -> list[dict]:
        """Summarize old turns to free context space. Returns a new list."""
        # Need at least keep_recent turn pairs + the initial user message to compact
        # A turn pair is (assistant, user), so keep_recent pairs = keep_recent * 2 messages
        keep_count = keep_recent * 2
        # messages[0] is always the initial objective — never touch it
        if len(messages) <= keep_count + 1:
            return messages  # nothing old enough to compact

        initial = messages[0]
        compact_zone = messages[1:-(keep_count)]
        keep_zone = messages[-(keep_count):]

        if len(compact_zone) < 4:  # less than 2 turn pairs — not worth it
            return messages

        # Find the compaction watermark — how many messages are already summaries
        watermark = 0
        for i, m in enumerate(compact_zone):
            if isinstance(m.get("content", ""), str) and m["content"].startswith("[Summary of turns"):
                watermark = i + 1
            else:
                break

        already_summarized = compact_zone[:watermark]
        unsummarized = compact_zone[watermark:]

        if len(unsummarized) < 4:  # less than 2 turn pairs
            return messages

        # Take one batch
        batch_msgs = min(len(unsummarized), _COMPACT_BATCH_SIZE * 2)
        batch = unsummarized[:batch_msgs]
        remaining = unsummarized[batch_msgs:]

        # Extract protected content from the batch
        protected = _extract_protected_blocks(batch)

        # Summarize the batch via LLM
        batch_text = _build_batch_text(batch)
        turn_start = watermark // 2 + 1
        turn_end = turn_start + batch_msgs // 2 - 1

        try:
            from core.config import get as _cfg_get
            from core.config import get_fast_model
            compact_model = _cfg_get("compact_model") or get_fast_model()

            resp = self.llm.run(
                model=compact_model,
                system=_COMPACT_SYSTEM,
                messages=[{"role": "user", "content":
                    f"Summarize these turns ({turn_start}-{turn_end}) from the agent's run:\n\n{batch_text}"}],
                max_tokens=1500,
            )

            summary_text = ""
            for block in (resp.content or []):
                if getattr(block, "type", None) == "text":
                    summary_text += block.text

            if not summary_text.strip():
                return messages  # summarizer produced nothing — keep originals

            # Track cost
            usage = getattr(resp, "usage", None)
            if usage:
                in_tok = getattr(usage, "input_tokens", 0)
                out_tok = getattr(usage, "output_tokens", 0)
                cache_tok = getattr(usage, "cache_read_input_tokens", 0)
                cost = estimate_cost(compact_model, in_tok, out_tok, cache_tok, 0)
                self._emit("compact_cost", input=in_tok, output=out_tok, cost=cost,
                           turns_summarized=batch_msgs // 2)

        except Exception as e:
            self._print(f"[dim]compaction skipped — summarizer error: {e}[/dim]")
            return messages  # on any failure, keep originals

        summary_msg = {
            "role": "user",
            "content": f"[Summary of turns {turn_start}-{turn_end}]:\n{summary_text.strip()}"
        }

        self._print(f"[dim]⊘ compacted turns {turn_start}-{turn_end} "
                     f"({batch_msgs} messages → 1 summary + {len(protected)} protected)[/dim]")
        self._emit("context_compacted", turns=f"{turn_start}-{turn_end}",
                   messages_removed=batch_msgs, protected_kept=len(protected))

        # Reassemble: initial + already summarized + new summary + protected + remaining + keep zone
        result = [initial]
        result.extend(already_summarized)
        result.append(summary_msg)
        result.extend(protected)
        result.extend(remaining)
        result.extend(keep_zone)
        return result

    def _handle_record_fact(self, inputs: dict) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        action = (inputs.get("action") or "record").strip()
        fact_id = (inputs.get("fact_id") or "").strip()

        if action == "retract":
            if not fact_id:
                return {"recorded": False, "error": "fact_id is required for retract"}
            reason = (inputs.get("reason") or "").strip()
            if not reason:
                return {"recorded": False, "error": "reason is required for retract — what disproved it?"}
            fact = self.state.retract_fact(fact_id, reason)
            if not fact:
                return {"recorded": False, "error": f"fact {fact_id} not found"}
            self._print(f"  [yellow][fact retracted][/yellow] {fact.statement}")
            self._persist("upsert_fact", fact)
            return {"retracted": True, "id": fact.id,
                    "current_facts": self._summarize_facts()}

        if action == "update":
            if not fact_id:
                return {"recorded": False, "error": "fact_id is required for update"}
            fact = self.state.update_fact(
                fact_id,
                statement=(inputs.get("statement") or "").strip(),
                evidence=(inputs.get("evidence") or "").strip(),
                scope=(inputs.get("scope") or "").strip(),
                kind=(inputs.get("kind") or "").strip(),
            )
            if not fact:
                return {"recorded": False, "error": f"fact {fact_id} not found"}
            sc = f" [{fact.scope}]" if fact.scope else ""
            self._print(f"  [cyan][fact updated][/cyan] ({fact.kind}){sc} {fact.statement}")
            self._persist("upsert_fact", fact)
            return {"updated": True, "id": fact.id, "kind": fact.kind,
                    "current_facts": self._summarize_facts()}

        # Default: action == "record"
        statement = (inputs.get("statement") or "").strip()
        evidence  = (inputs.get("evidence") or "").strip()
        if not statement:
            return {"recorded": False, "error": "statement is required"}
        if not evidence:
            return {"recorded": False,
                    "error": "evidence is required — a fact with no command+output proof is not confirmed"}
        fact = self.state.record_fact(
            kind=inputs.get("kind", "target") or "target",
            statement=statement,
            evidence=evidence,
            scope=inputs.get("scope", "") or "",
            supersedes=inputs.get("supersedes", "") or "",
        )
        sc = f" [{fact.scope}]" if fact.scope else ""
        self._print(f"  [cyan][fact][/cyan] ({fact.kind}){sc} {fact.statement}")
        self._persist("upsert_fact", fact)
        return {"recorded": True, "id": fact.id, "kind": fact.kind,
                "current_facts": self._summarize_facts()}

    def _summarize_facts(self) -> list[str]:
        if not self.state:
            return []
        return [f"[{f.kind}] {f.statement[:100]}" for f in self.state.operational_facts
                if f.status != "retracted"]

    def _summarize_hypotheses(self) -> list[str]:
        if not self.state:
            return []
        return [f"[{h.status}] {h.claim[:100]}" for h in self.state.hypotheses
                if h.status == "open"]

    def _handle_record_hypothesis(self, inputs: dict) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        action = (inputs.get("action") or "record").strip()

        if action == "resolve":
            hyp_id = (inputs.get("hypothesis_id") or "").strip()
            if not hyp_id:
                return {"recorded": False, "error": "hypothesis_id is required for resolve"}
            status = (inputs.get("status") or "").strip()
            if status not in ("confirmed", "disproven", "superseded"):
                return {"recorded": False, "error": "status must be confirmed, disproven, or superseded"}
            hyp = self.state.resolve_hypothesis(
                hyp_id, status,
                outcome=(inputs.get("outcome") or "").strip(),
                finding_id=(inputs.get("finding_id") or "").strip(),
            )
            if not hyp:
                return {"recorded": False, "error": f"hypothesis {hyp_id} not found"}
            self._print(f"  [cyan][hypothesis {status}][/cyan] {hyp.claim}")
            self._persist("upsert_hypothesis", hyp)
            return {"resolved": True, "id": hyp.id, "status": status,
                    "open_hypotheses": self._summarize_hypotheses()}

        # Default: record
        claim = (inputs.get("claim") or "").strip()
        if not claim:
            return {"recorded": False, "error": "claim is required"}
        hyp = self.state.record_hypothesis(
            claim=claim,
            basis=(inputs.get("basis") or "").strip(),
            surface_id=(inputs.get("surface_id") or "").strip(),
        )
        self._print(f"  [cyan][hypothesis][/cyan] {hyp.claim}")
        self._persist("upsert_hypothesis", hyp)
        return {"recorded": True, "id": hyp.id,
                "open_hypotheses": self._summarize_hypotheses()}

    def _handle_record_coverage(self, inputs: dict) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        surface_id = (inputs.get("surface_id") or "").strip()
        category = (inputs.get("category") or "").strip()
        if not surface_id:
            return {"recorded": False, "error": "surface_id is required"}
        if not category:
            return {"recorded": False, "error": "category is required"}
        entry = self.state.record_coverage(
            surface_id=surface_id,
            category=category,
            tool=(inputs.get("tool") or "").strip(),
            result=(inputs.get("result") or "attempted").strip(),
            detail=(inputs.get("detail") or "").strip(),
        )
        self._print(f"  [dim][coverage][/dim] {category} → {entry.result}")
        return {"recorded": True, "surface_id": surface_id, "category": category, "result": entry.result}

    def _handle_record_ioc(self, inputs: dict) -> dict:
        value = (inputs.get("value") or "").strip()
        if not value:
            return {"recorded": False, "error": "value is required"}
        ioc_type = (inputs.get("ioc_type") or "other").strip()
        from core.models import IOC
        ioc = IOC(
            ioc_type=ioc_type,
            value=value,
            context=inputs.get("context", "") or "",
            source=inputs.get("source", "") or "",
        )
        self._print(f"  [cyan][ioc][/cyan] [{ioc_type}] {value}")
        self._persist("upsert_ioc", ioc)
        return {"recorded": True, "id": ioc.id, "ioc_type": ioc_type}

    def _handle_record_identity(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        username = (inputs.get("username") or "").strip() or None
        secret = (inputs.get("secret") or "").strip()
        secret_hash = (inputs.get("secret_hash") or "").strip()

        # Support old record_credential calls: map 'type' to 'secret_type', 'secret' to hash fields
        secret_type = inputs.get("secret_type") or inputs.get("type", "") or ""
        if secret_type == "hash" and secret and not secret_hash:
            secret_hash = secret
            secret = ""

        if not username and not secret and not secret_hash:
            return {"recorded": False, "error": "at least username or secret/secret_hash is required"}

        service = inputs.get("service", "") or ""
        service = _PROTO_TO_SERVICE.get(service.strip().lower(), service)
        ident = self.state.add_identity(
            username=username,
            realm=inputs.get("realm", "") or "",
            service=service,
            secret=secret,
            secret_hash=secret_hash,
            secret_type=secret_type,
            secret_format=inputs.get("secret_format", "") or "",
            location=inputs.get("location", "") or "",
            port=inputs.get("port"),
            source_agent=source_agent,
            verified=bool(inputs.get("verified", False)),
            notes=inputs.get("notes", "") or "",
        )
        if ident is None:
            return {"recorded": False, "error": "no identity data provided"}

        label = f"{ident.username + ':' if ident.username else ''}{ident.secret_masked or '(no secret)'}"
        realm_str = f" [{ident.realm}]" if ident.realm else ""
        svc_str = f" ({ident.service})" if ident.service else ""
        self._print(f"  [magenta][identity][/magenta]{svc_str}{realm_str} {label}"
                    + (f"  @ {', '.join(ident.locations)}" if ident.locations else ""))
        has_secret = bool(ident.secret or ident.secret_hash)
        evt = "credential" if has_secret else "identity"
        self._emit(evt,
                   username=ident.username or "", realm=ident.realm,
                   service=ident.service, secret=ident.secret,
                   secret_hash=ident.secret_hash, secret_masked=ident.secret_masked,
                   secret_format=ident.secret_format, secret_type=ident.secret_type,
                   locations=list(ident.locations), verified=ident.verified,
                   notes=ident.notes)
        self._persist("upsert_identity", ident)
        return {"recorded": True, "id": ident.id, "username": ident.username,
                "service": ident.service, "realm": ident.realm}

    # Backward-compat alias
    _handle_record_credential = _handle_record_identity

    def _handle_record_achievement(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        capability = (inputs.get("capability") or "").strip()
        description = (inputs.get("description") or "").strip()
        if not capability or not description:
            return {"recorded": False, "error": "capability and description are required"}
        scope = (inputs.get("scope") or "").strip()
        finding_ids = inputs.get("finding_ids") or []
        surface_id = (inputs.get("surface_id") or "").strip()

        ach = self.state.add_achievement(
            capability=capability, description=description, scope=scope,
            finding_ids=finding_ids, surface_id=surface_id, agent=source_agent)

        self._print(f"  [bold magenta][achievement][/bold magenta] {capability}"
                    + (f" @ {scope}" if scope else "") + f" — {description}")
        self._emit("achievement", capability=capability, description=description,
                   scope=scope, agent=source_agent, id=ach.id)
        self._persist("upsert_achievement", ach)
        return {"recorded": True, "id": ach.id, "capability": capability, "scope": scope}

    def _handle_merge_identity(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"merged": False, "error": "No engagement state attached"}
        source_id = (inputs.get("source_id") or "").strip()
        target_id = (inputs.get("target_id") or "").strip()
        if not source_id or not target_id:
            return {"merged": False, "error": "both source_id and target_id are required"}

        result = self.state.merge_identity(source_id, target_id)
        if result.get("merged"):
            target = next((i for i in self.state.identities if i.id == target_id), None)
            self._print(f"  [magenta][merge][/magenta] {source_id} → {target_id}"
                        + (f" ({target.username})" if target and target.username else ""))
            self._emit("identity_merge", source_id=source_id, target_id=target_id,
                       agent=source_agent)
            if target:
                self._persist("upsert_identity", target)
                self._persist("delete_identity", source_id)
        return result

    def _handle_record_service(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        host = (inputs.get("host") or "").strip()
        if not host:
            return {"recorded": False, "error": "host is required (the target IP)"}
        if _is_loopback_host(host):
            return {"recorded": False, "error": _LOOPBACK_HINT}
        item = self.state.annotate_service(
            host=host, port=inputs.get("port"),
            service=inputs.get("service", "") or "",
            app=inputs.get("app", "") or "",
            version=inputs.get("version", "") or "",
            tech=inputs.get("tech", "") or "",
            os=inputs.get("os", "") or "",
            hostname=inputs.get("hostname", "") or "",
            vhost=inputs.get("vhost", "") or "",
            bind=inputs.get("bind", "") or "",
            source_agent=source_agent,
        )
        fp = (f"{item['app']} {item['version']}".strip()) if item.get("app") else ""
        vh = item.get("vhost", "")
        label = f"{host}{':' + str(item['port']) if item.get('port') else ''}{' (' + vh + ')' if vh else ''}"
        detail = " ".join(x for x in (item.get("service"), fp, item.get("tech"), item.get("os")) if x)
        self._print(f"  [cyan][service][/cyan] {label}  {detail}")
        self._emit("service", host=host, port=item.get("port"),
                   service=item.get("service", ""), app=item.get("app", ""),
                   version=item.get("version", ""), tech=item.get("tech", ""),
                   os=item.get("os", ""), hostname=inputs.get("hostname", "") or "",
                   vhost=vh, bind=item.get("bind", ""))
        return {"recorded": True, "host": host, "port": item.get("port")}

    def _handle_record_flag(self, inputs: dict, source_agent: str) -> dict:
        if not self.state:
            return {"recorded": False, "error": "No engagement state attached"}
        value = (inputs.get("value") or "").strip()
        if not value:
            return {"recorded": False, "error": "value is required (the flag string)"}
        flag = self.state.add_flag(
            value=value, location=inputs.get("location", "") or "",
            source_agent=source_agent, verified=bool(inputs.get("verified", False)),
            level=inputs.get("level", "") or "",
        )
        if flag is None:
            return {"recorded": False, "error": "empty flag"}
        tag = "✓" if flag.verified else "?"
        level_tag = f" [{flag.level}]" if flag.level else ""
        self._print(f"  [bold green][FLAG {tag}]{level_tag}[/bold green] {flag.value}"
                    + (f"  @ {flag.location}" if flag.location else ""))
        self._emit("flag", value=flag.value, location=flag.location,
                   verified=flag.verified, level=flag.level)
        return {"recorded": True, "value": flag.value}

    # ── final-response enrichment ─────────────────────────────────────────────

    def _extract_and_enrich(self, text: str, run: EngagementRun, target: str):
        # Backstop only — the report writer submits its narrative via write_report and
        # enriches findings via annotate_finding. This still catches a specialist that
        # closes with a ```json``` findings block. Brace-match rather than a
        # fence-terminated regex so an inner ``` in a value can't truncate the capture.
        data = _first_json_object(text)
        if not isinstance(data, dict) or not (
            data.keys() & {"findings", "technical_overview", "executive_summary"}
        ):
            return  # incidental JSON in a handoff, not a report block

        if not run.technical_overview and data.get("technical_overview"):
            run.technical_overview = self._redact_secrets(data["technical_overview"])
        if not run.executive_summary and data.get("executive_summary"):
            run.executive_summary = self._redact_secrets(data["executive_summary"])

        for f in data.get("findings", []):
            remediation = f.get("remediation", [])
            if isinstance(remediation, str):
                remediation = [remediation]

            # Strip any credential secrets the model may have written into the finding.
            f["title"]       = self._redact_secrets(f.get("title", ""))
            f["description"] = self._redact_secrets(f.get("description", ""))
            f["impact"]      = self._redact_secrets(f.get("impact", ""))
            if f.get("evidence"):
                f["evidence"] = self._redact_obj(_as_evidence_dict(f["evidence"]))

            cvss = _coerce_cvss(f.get("cvss"))

            title = f.get("title", "")
            ftype = f.get("type")
            existing = next(
                (e for e in run.findings if e.title.lower() == title.lower()), None
            )
            if existing is None:
                # fuzzy match so a reworded title enriches, not duplicates
                from core.utils import title_similarity
                existing = next(
                    (e for e in run.findings
                     if (ftype is None or e.type == ftype)
                     and title_similarity(title, e.title) >= 0.6), None
                )

            if existing:
                if cvss:
                    existing.cvss = cvss
                if f.get("impact"):
                    existing.impact = f["impact"]
                if remediation:
                    existing.remediation = remediation
                final_desc = f.get("description", "")
                if len(final_desc) > len(existing.description):
                    existing.description = final_desc
                if f.get("severity"):
                    existing.severity = f["severity"]
            else:
                finding = Finding(
                    type=f.get("type", "recon"),
                    severity=f.get("severity", "info"),
                    title=title,
                    description=f.get("description", ""),
                    impact=f.get("impact", ""),
                    target=target,
                    evidence=f.get("evidence", {}),
                    cvss=cvss,
                    remediation=remediation,
                )
                run.findings.append(finding)
                color = SEV_COLOR.get(finding.severity, "white")
                self._print(
                    f"  [bold {color}][{finding.severity.upper()}][/bold {color}] {finding.title}"
                )
                self._emit_annotation(finding)

    # ── utilities ─────────────────────────────────────────────────────────────

    def _print_summary(self, run: EngagementRun):
        counts: dict = {}
        for f in run.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        confirmed   = sum(1 for f in run.findings if f.verified)
        unconfirmed = len(run.findings) - confirmed

        lines = [
            f"Status: {run.status}  |  Findings: {len(run.findings)}  "
            f"(confirmed: {confirmed}  potential: {unconfirmed})"
        ]
        for sev in ["critical", "high", "medium", "low", "info"]:
            if counts.get(sev):
                lines.append(f"  {sev.upper()}: {counts[sev]}")

        self._print(Panel("\n".join(lines), title=f"Run {run.id} complete"))
        self._emit("agent_done", agent=run.agent, status=run.status,
                   findings_count=len(run.findings), cost=run.estimated_cost_usd)

    def _save_run(self, run: EngagementRun):
        if not self._save_individual_runs:
            return
        safe_target = _safe_filename_part(run.target)
        safe_agent  = _safe_filename_part(run.agent)
        path = self.results_dir / f"{run.id}_{safe_agent}_{safe_target}.json"
        path.write_text(run.model_dump_json(indent=2), encoding="utf-8")
