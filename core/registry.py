"""Tool registry construction and agent/pipeline helpers.

Previously private helpers in main.py — moved here so ui/app.py and the CLI
can both import them without coupling UI code to the entry-point script.
"""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.agent_loader import AgentDefinition

from core.paths import AGENTS_DIR
from core.tool_registry import ToolRegistry, Tool

# (module_path, function_name, [tags]) — tags drive contextual filtering (#61)
# so the exploitation agent (scope:*) sees a focused schema per surface.
_TOOL_MODULES: list[tuple[str, str, list[str]]] = [
    # Web / HTTP
    ("tools.nmap_scan",        "nmap_scan",        ["network", "web"]),
    ("tools.masscan",          "masscan",          ["network"]),
    ("tools.tls_inspect",      "tls_inspect",      ["web", "crypto"]),
    ("tools.gobuster_dir",     "gobuster_dir",     ["web"]),
    ("tools.ffuf",             "ffuf",             ["web", "injection"]),
    ("tools.nuclei_scan",      "nuclei_scan",      ["web"]),
    ("tools.http_request",     "http_request",     []),       # core — always included
    ("tools.hosts_entry",      "hosts_entry",      []),       # core
    ("tools.captcha_solve",    "captcha_solve",    ["web"]),
    ("tools.port_forward",     "port_forward",     []),       # core
    ("tools.web_search",       "web_search",       []),       # core
    ("tools.fetch_url",        "fetch_url",        []),       # core
    ("tools.sqlmap_scan",      "sqlmap_scan",      ["web", "injection", "database"]),
    ("tools.dalfox",           "dalfox",           ["web", "injection"]),
    ("tools.oob_listener",     "oob_listener",     []),       # core
    # Network / Infrastructure
    ("tools.netexec",          "netexec",          ["smb", "ad", "network"]),
    ("tools.hydra",            "hydra",            ["network", "crypto"]),
    ("tools.enum4linux_ng",    "enum4linux_ng",    ["smb", "ad"]),
    ("tools.searchsploit",     "searchsploit",     []),       # core
    ("tools.ysoserial",        "ysoserial",        ["web", "injection"]),
    # Active Directory / Kerberos / Coercion
    ("tools.ldapsearch_query",    "ldapsearch_query",    ["ad"]),
    ("tools.kerbrute",            "kerbrute",            ["ad", "crypto"]),
    ("tools.impacket_kerberos",   "impacket_kerberos",   ["ad", "crypto"]),
    ("tools.hashcat_crack",       "hashcat_crack",       ["crypto"]),
    ("tools.john",                "john",                ["crypto"]),
    ("tools.hash_extract",        "hash_extract",        ["crypto"]),
    ("tools.bloodhound_python",   "bloodhound_python",   ["ad"]),
    ("tools.certipy_ad",          "certipy_ad",          ["ad", "crypto"]),
    ("tools.impacket_ntlmrelay",  "impacket_ntlmrelay",  ["ad", "network"]),
    ("tools.petitpotam",          "petitpotam",          ["ad", "network"]),
    ("tools.coercer",             "coercer",             ["ad", "network"]),
    ("tools.rpcclient",           "rpcclient",           ["smb", "ad"]),
    ("tools.smbclient",           "smbclient",           ["smb", "file"]),
    ("tools.snmp_enum",           "snmp_enum",           ["network"]),
    # Databases
    ("tools.impacket_mssql",   "impacket_mssql",  ["database"]),
    ("tools.mongosh_query",    "mongosh_query",    ["database"]),
    ("tools.redis_query",      "redis_query",      ["database"]),
    # IIS / web extensions
    ("tools.iis_shortname",    "iis_shortname",    ["web"]),
    # Cloud
    ("tools.awscli",           "awscli",           ["cloud"]),
    ("tools.gcloud",           "gcloud",           ["cloud"]),
    # VCS
    ("tools.git_ops",          "git_ops",          ["code"]),
    # Code analysis
    ("tools.semgrep",          "semgrep",          ["code"]),
    ("tools.bandit",           "bandit",           ["code"]),
    ("tools.trufflehog",       "trufflehog",       ["code"]),
    ("tools.gitleaks",         "gitleaks",         ["code"]),
    ("tools.trivy",            "trivy",            ["code"]),
    ("tools.safety_check",     "safety_check",     ["code"]),
    # Reverse engineering / binary
    ("tools.file_identify",    "file_identify",    ["binary"]),
    ("tools.strings_extract",  "strings_extract",  ["binary"]),
    ("tools.readelf_analyze",  "readelf_analyze",  ["binary"]),
    ("tools.binwalk_scan",     "binwalk_scan",     ["binary"]),
    ("tools.yara_scan",        "yara_scan",        ["binary"]),
    ("tools.strace_run",       "strace_run",       ["binary"]),
    ("tools.ltrace_run",       "ltrace_run",       ["binary"]),
    # Post-exploitation / interactive clients
    ("tools.ssh_exec",         "ssh_exec",         []),       # core
    ("tools.ftp_client",       "ftp",              ["network", "file"]),
    ("tools.nc",               "nc",               []),       # core
    ("tools.telnet_client",    "telnet",           []),       # core
    # Foothold / blind-RCE
    ("tools.ssh_keygen",       "ssh_keygen",       []),       # core
    ("tools.web_exec",         "web_exec",         []),       # core
    # Ad-hoc scripting (custom exploits / tools at runtime)
    ("tools.run_script",       "run_script",       []),       # core
    # Local shell for inspecting downloaded/local files (strings/cat/grep/unzip)
    ("tools.local_exec",       "local_exec",       []),       # core
    # File read/write (write sandboxed to ai_workspace/)
    ("tools.read_file",        "read_file",        []),       # core
    ("tools.write_file",       "write_file",       []),       # core
    # Long-lived offensive daemons (responder / ntlmrelayx / mitm6) with read/stop
    ("tools.run_daemon",       "run_daemon",       ["ad", "network"]),
    # Self-provisioning missing tooling
    ("tools.pip_install",      "pip_install",      []),       # core
    ("tools.apt_install",      "apt_install",      []),       # core
]


def build_registry() -> ToolRegistry:
    registry = ToolRegistry()
    for module_path, func_name, tags in _TOOL_MODULES:
        mod = importlib.import_module(module_path)
        registry.register(Tool(
            name=mod.TOOL_DEFINITION["name"],
            description=mod.TOOL_DEFINITION["description"],
            input_schema=mod.TOOL_DEFINITION["input_schema"],
            func=getattr(mod, func_name),
            tags=tags,
        ))
    return registry


def load_all_agents() -> dict[str, "AgentDefinition"]:
    """Load every agent from the agents directory tree. Returns {name: AgentDefinition}."""
    from core.agent_loader import discover_agents
    return discover_agents(AGENTS_DIR)


