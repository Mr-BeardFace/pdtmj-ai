from __future__ import annotations

import json
import logging
import os
import queue
import re
import threading
from collections import deque
from datetime import datetime, timezone
from core.timeutil import now_utc
from typing import Optional

from rich.markup import escape as markup_escape
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Input, RichLog, Static, ListView, ListItem, Label,
    TextArea, TabbedContent, TabPane, DataTable,
)
from textual import events, work
from textual.message import Message
from textual.suggester import Suggester

from ui.commands import (
    dispatch as cmd_dispatch,
    handle_cred_add,
    handle_analyst,
    handle_endop,
    handle_ioc,
)
from core.utils import mask_secret
from core.paths import (RESULTS_DIR, AGENTS_DIR, LOGS_DIR, ASSESSMENTS_DIR,
                        OPS_DIR, set_assessment_dir, use_assessment_scratch)
from core.artifacts import ArtifactStore
from core.registry import build_registry, load_all_agents
from core.agent_loader import load_agent
from core.llm_client import LLMClient, APIAccountLimitError, APIAuthError, APIConnectionError, ModelRefusalError
from core.orchestrator import Orchestrator
from core.engagement_state import EngagementState
from core.session_log import SessionLogger
from core.models import Assessment

_MARKUP_RE = re.compile(r"\[/?[^\]]*\]")

# Bounds on retained log volume so a busy engagement (many background tools firing
# events) can't grow render/memory cost without limit. Pane keeps recent scrollback;
# the Ctrl+L history keeps far more; the genuinely-full tool output lives in artifacts.
_ACTIVITY_PANE_MAX = 5000        # lines retained in the live activity RichLog
_CMD_LOG_MAX = 1000              # lines retained in the command RichLog
_ACTIVITY_HISTORY_MAX = 50000    # lines retained for the Ctrl+L modal / copy
_IDENTITY_PER_SERVICE = 25       # max identities shown per service in the Identities tab



class CmdInput(Input):
    """Input that preserves newlines from pasted text."""

    def _on_paste(self, event: events.Paste) -> None:
        event.prevent_default()
        event.stop()
        self.insert_text_at_cursor(event.text)

    def insert_text_at_cursor(self, text: str) -> None:
        # ponytail: Input.insert_text_at_cursor strips \n; we keep them
        cur = self.cursor_position
        before = self.value[:cur]
        after = self.value[cur:]
        self.value = before + text + after
        self.cursor_position = cur + len(text)


class DynamicSuggester(Suggester):
    """Input ghost-text suggester driven by the app's live candidate pools."""

    def __init__(self, app: "PentestApp") -> None:
        super().__init__(use_cache=False, case_sensitive=False)
        self._app = app

    async def get_suggestion(self, value: str) -> str | None:
        return self._app._current_suggestion(value)


_SEV_COLOR = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "blue",
    "info":     "dim",
}
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# key:value / key=value pairs whose key looks credential-y. Best-effort defense so a
# secret sitting in tool output shown in the pane is masked BEFORE the agent records
# it (record_credential is what makes it a KNOWN secret, and that fires a call later —
# until then the exact-secret redactor can't see it). e.g. BindPass: "Em3rg…".
_SECRETISH = re.compile(
    r'(?i)\b(pass(?:word)?|pwd|passwd|secret|token|api[_-]?key|bindpass|auth(?:orization)?)'
    r'\b\s*[:=]\s*"?([^\s"\',;}]{4,})"?'
)


def _mask_val(v: str) -> str:
    return (v[:2] + "…") if len(v) > 3 else "…"


def _scrub_secretish(text: str) -> str:
    """Mask the value in credential-shaped key:value pairs. Catches the common leak
    (a password/bindpass/token printed verbatim in a log or command output) before
    it's ever recorded, without needing to know the secret in advance."""
    return _SECRETISH.sub(lambda m: m.group(0).replace(m.group(2), _mask_val(m.group(2))), text)


def _result_text(output) -> str:
    """The main human-readable text of a tool result dict (stdout/body/raw/…), else
    a compact JSON of the non-empty structured fields."""
    keys = ("stdout", "output", "text", "body", "raw", "result", "response", "content", "data")
    if isinstance(output, dict):
        for k in keys:
            v = output.get(k)
            if isinstance(v, str) and v.strip():
                return v
        slim = {k: v for k, v in output.items()
                if k != "_command" and v not in (None, "", [], {})
                and not (isinstance(v, str) and not v.strip())}
        return json.dumps(slim, default=str) if slim else ""
    return str(output or "")


def _evidence_slice(text: str, needle: str, context: int = 3) -> list[str]:
    """The line containing `needle` plus `context` lines either side, the found line
    marked with '►'. Empty list if the needle isn't present. Used to surface the
    exact line that triggered a recorded credential/finding, with its context."""
    if not needle:
        return []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if needle in ln:
            lo, hi = max(0, i - context), min(len(lines), i + context + 1)
            return [("► " if j == i else "  ") + lines[j].rstrip() for j in range(lo, hi)]
    return []

_CSS = """
Screen {
    background: #0d1117;
    color: #e6edf3;
    layout: vertical;
}

#status-bar {
    height: 1;
    background: #161b22;
    color: #58a6ff;
    padding: 0 1;
    text-style: bold;
}

#main-panes {
    height: 1fr;
}

/* ── Left pane ─────────────────────────────────── */

#left-pane {
    width: 33%;
    border-right: solid #30363d;
    layout: vertical;
}

#findings-list {
    height: 1fr;
    min-height: 5;
    background: #0d1117;
    scrollbar-color: #30363d #0d1117;
}

#findings-list > ListItem {
    background: #0d1117;
    padding: 0 1;
}

#findings-list > ListItem:hover {
    background: #161b22;
}

#findings-list > ListItem.--highlight {
    background: #1c2128;
}

#info-tabs {
    height: 1fr;
    border-top: solid #30363d;
}

.host-os {
    height: 1;
    background: #161b22;
    color: #8b949e;
    padding: 0 1;
    display: none;
}

TabbedContent {
    background: #0d1117;
}

TabPane {
    background: #0d1117;
    padding: 0;
}

DataTable {
    background: #0d1117;
    height: 1fr;
}

DataTable > .datatable--header {
    background: #161b22;
    color: #3fb950;
}

DataTable > .datatable--cursor {
    background: #1c2128;
}

/* ── Right pane ────────────────────────────────── */

#right-pane {
    width: 1fr;
    layout: vertical;
}

#activity-log {
    height: 7fr;
    background: #0d1117;
    scrollbar-color: #30363d #0d1117;
    padding: 0 1 1 1;   /* permanent blank row under the last line */
}

#cmd-dialogue {
    height: 3fr;
    border-top: dashed #30363d;
    layout: vertical;
    display: none;
}

#cmd-log {
    height: 1fr;
    background: #0d1117;
    scrollbar-color: #30363d #0d1117;
    padding: 0 1;
}

#next-steps-content {
    height: 1fr;
    background: #0d1117;
    scrollbar-color: #30363d #0d1117;
    padding: 0 1;
    overflow-x: auto;
}

#next-steps-content > ListItem {
    width: auto;
}

#next-steps-content Static {
    width: auto;
}

/* ── Shared ────────────────────────────────────── */

.pane-header {
    background: #161b22;
    color: #3fb950;
    text-style: bold;
    padding: 0 1;
    height: 1;
}

.pane-header-toggle {
    background: #161b22;
    color: #3fb950;
    text-style: bold;
    padding: 0 1;
    height: 1;
}

.pane-header-toggle:hover {
    background: #1c2128;
    color: #58a6ff;
}

Input {
    height: 3;
    background: #0d1117;
    border: tall #30363d;
    border-top: tall #58a6ff;
    color: #e6edf3;
    padding: 0 1;
}

Input:focus {
    border: tall #58a6ff;
}

/* ── Modals ────────────────────────────────────── */

FindingDetailModal, ActivityLogModal {
    align: center middle;
}

#modal-outer {
    width: 82%;
    height: 82%;
    background: #161b22;
    border: solid #58a6ff;
    padding: 1 2;
    layout: vertical;
}

#modal-title {
    color: #58a6ff;
    text-style: bold;
    height: 1;
    margin-bottom: 1;
}

#modal-body {
    height: 1fr;
    background: #0d1117;
    color: #e6edf3;
}

#modal-hint {
    height: 1;
    color: #484f58;
    margin-top: 1;
}
"""


# ── Modals ────────────────────────────────────────────────────────────────────

class FindingDetailModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close"), ("q", "dismiss", "Close")]

    def __init__(self, finding: dict) -> None:
        super().__init__()
        self._finding = finding

    def compose(self) -> ComposeResult:
        f   = self._finding
        sev = f.get("severity", "info").upper()
        col = _SEV_COLOR.get(f.get("severity", "info"), "white")

        lines = [
            f"[{col}][{sev}][/{col}]  {f.get('title', '')}",
            f"Type: {f.get('type', '')}   Verified: {'Yes' if f.get('verified') else 'No'}",
            f"Target: {f.get('target', '')}",
            "",
        ]
        for section, key in [
            ("Description", "description"),
            ("Impact",       "impact"),
        ]:
            if f.get(key):
                lines += [f"── {section} ──", f[key], ""]

        if f.get("remediation"):
            rem = f["remediation"]
            if isinstance(rem, list):
                rem = "\n".join(f"  • {r}" for r in rem)
            lines += ["── Remediation ──", rem, ""]

        if f.get("cvss") and f["cvss"].get("vector"):
            c = f["cvss"]
            lines += [
                "── CVSS 3.1 ──",
                f"  {c.get('vector', '')}",
                f"  Base {c.get('base_score', '')}  "
                f"Temporal {c.get('temporal_score', '')}  "
                f"Environmental {c.get('environmental_score', '')}",
                "",
            ]

        if f.get("evidence"):
            ev = f["evidence"]
            if isinstance(ev, dict):
                ev = json.dumps(ev, indent=2)
            lines += ["── Evidence ──", str(ev), ""]

        with Vertical(id="modal-outer"):
            yield Static("  Finding Detail", id="modal-title")
            yield TextArea("\n".join(lines), id="modal-body", read_only=True)
            yield Static("  [dim]Esc / q — close[/dim]", id="modal-hint")


class ActivityLogModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close"), ("q", "dismiss", "Close")]

    def __init__(self, lines: list) -> None:
        super().__init__()
        self._lines = lines

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-outer"):
            yield Static("  Activity Log", id="modal-title")
            yield RichLog(id="modal-body", markup=True, highlight=False, wrap=True)
            yield Static(
                "  [dim]Esc / q — close  ·  Ctrl+Y to copy all[/dim]",
                id="modal-hint",
            )

    def on_mount(self) -> None:
        log = self.query_one("#modal-body", RichLog)
        for line in self._lines:
            log.write(line)


class CmdLogModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close"), ("q", "dismiss", "Close")]

    def __init__(self, text: str) -> None:
        super().__init__()
        self._text = text

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-outer"):
            yield Static("  Command Log", id="modal-title")
            yield TextArea(self._text, id="modal-body", read_only=True)
            yield Static(
                "  [dim]Esc / q — close  ·  select + Ctrl+C to copy[/dim]",
                id="modal-hint",
            )


class ConfirmQuitModal(ModalScreen):
    """Quit-while-running confirmation."""
    BINDINGS = [("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-outer"):
            yield Static("  Quit while agent is running?", id="modal-title")
            yield Static(
                "  An agent is still running. Quitting now will abandon the current run.\n"
                "  Any findings collected so far have been saved.",
                id="modal-body",
            )
            yield Input(placeholder="y to confirm, Esc to cancel", id="key-input")
            yield Static("  [dim]y — quit  |  Esc — continue[/dim]", id="modal-hint")

    def on_mount(self) -> None:
        self.query_one("#key-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.value.strip().lower() == "y":
            self.dismiss(True)
        else:
            self.dismiss(False)


class KeySetModal(ModalScreen):
    """Modal for securely entering the API key (masked input)."""
    BINDINGS = [("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-outer"):
            yield Static("  Set Anthropic API Key", id="modal-title")
            yield Static(
                "  Key will be stored in your system keychain — not written to disk.\n"
                "  Press Enter to save, Esc to cancel.",
                id="modal-body",
            )
            yield Input(placeholder="sk-ant-...", password=True, id="key-input")
            yield Static("  [dim]Esc — cancel[/dim]", id="modal-hint")

    def on_mount(self) -> None:
        self.query_one("#key-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        key = event.value.strip()
        if key:
            self.dismiss(key)
        else:
            self.dismiss(None)


class ExploitConfirmModal(ModalScreen):
    """Approve / deny an exploitation-phase agent before it runs."""
    BINDINGS = [("escape", "deny", "Deny")]

    def __init__(self, agent_name: str, findings: list[dict]) -> None:
        super().__init__()
        self._agent_name = agent_name
        self._findings   = findings

    def compose(self) -> ComposeResult:
        lines = [
            f"  The pipeline wants to run [bold]{self._agent_name}[/bold] (exploitation phase).",
            "",
        ]
        if self._findings:
            lines.append("  Findings that triggered it:")
            for f in self._findings[:8]:
                sev = f.get("severity", "info")
                col = _SEV_COLOR.get(sev, "white")
                lines.append(f"    [{col}][{sev.upper()}][/{col}] {markup_escape(f.get('title', ''))}")
            if len(self._findings) > 8:
                lines.append(f"    … and {len(self._findings) - 8} more")
        with Vertical(id="modal-outer"):
            yield Static("  ⚠ Approve exploitation?", id="modal-title")
            yield Static("\n".join(lines), id="modal-body")
            yield Input(placeholder="y = yes  /  n = no  /  a = yes to all", id="key-input")
            yield Static("  [dim]y — approve  |  n / Esc — skip  |  a — approve all[/dim]", id="modal-hint")

    def on_mount(self) -> None:
        # Steal focus to the modal's own input. Without this the main command input
        # keeps focus (it's live during a run for operator interrupts), so the y/n/a
        # keystrokes — and the Enter — get sent to the LLM instead of answering here.
        self.query_one("#key-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        ans = event.value.strip().lower()
        self.dismiss(ans if ans in ("y", "a") else "n")

    def action_deny(self) -> None:
        self.dismiss("n")


class ToolGateModal(ModalScreen):
    """Approve / deny a single high-impact tool call."""
    BINDINGS = [("escape", "deny", "Deny")]

    def __init__(self, tool_name: str, inputs: dict) -> None:
        super().__init__()
        self._tool_name = tool_name
        self._inputs    = inputs

    def compose(self) -> ComposeResult:
        lines = [f"  Tool: [bold]{self._tool_name}[/bold]", ""]
        for k, v in list(self._inputs.items())[:4]:
            lines.append(f"    {k}: {markup_escape(str(v)[:120])}")
        with Vertical(id="modal-outer"):
            yield Static("  ⚠ Approve high-impact tool?", id="modal-title")
            yield Static("\n".join(lines), id="modal-body")
            yield Input(placeholder="y = yes  /  n = no", id="key-input")
            yield Static("  [dim]y — run it  |  n / Esc — skip[/dim]", id="modal-hint")

    def on_mount(self) -> None:
        self.query_one("#key-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        ans = event.value.strip().lower()
        self.dismiss("y" if ans == "y" else "n")

    def action_deny(self) -> None:
        self.dismiss("n")


# ── Main App ──────────────────────────────────────────────────────────────────

class PentestApp(App):
    TITLE = "PDTMJ-AI"
    CSS = _CSS
    BINDINGS = [
        Binding("ctrl+c",      "request_quit",        "Quit"),
        Binding("ctrl+l",      "show_activity_log",   "Full Log",    show=False),
        Binding("ctrl+y",      "copy_activity_log",   "Copy Log",    show=False),
        Binding("ctrl+d",      "toggle_cmd_dialogue", "Commands",    show=False),
        Binding("up",          "history_prev",        "History ↑",   show=False),
        Binding("down",        "history_next",        "History ↓",   show=False),
        # Tab accepts the current completion; falls back to focus nav when none.
        Binding("tab",         "accept_completion",   "Complete",    show=False, priority=True),
        # Pane resize — priority so they fire even when Input has focus
        Binding("ctrl+left",   "pane_shrink_left",    "Narrow left", show=False, priority=True),
        Binding("ctrl+right",  "pane_grow_left",      "Widen left",  show=False, priority=True),
        Binding("ctrl+up",     "pane_grow_right",    "Grow log",    show=False, priority=True),
        Binding("ctrl+down",   "pane_shrink_right",  "Shrink log",  show=False, priority=True),
    ]

    # ── Internal messages (posted from worker threads via post_message) ──────────

    class Activity(Message):
        def __init__(self, text: str) -> None:
            self.text = text; super().__init__()

    class Running(Message):
        def __init__(self, active: bool) -> None:
            self.active = active; super().__init__()

    class Finding(Message):
        def __init__(self, finding: dict) -> None:
            self.finding = finding; super().__init__()

    class Port(Message):
        def __init__(self, ip: str, entry: dict) -> None:
            self.ip = ip; self.entry = entry; super().__init__()

    class OsInfo(Message):
        def __init__(self, ip: str, os_str: str) -> None:
            self.ip = ip; self.os_str = os_str; super().__init__()

    class Cred(Message):
        def __init__(self, secret_type: str = "", username: str = "", secret: str = "",
                     secret_masked: str = "", secret_format: str = "",
                     secret_hash: str = "", realm: str = "", service: str = "",
                     locations: list | None = None,
                     verified: bool = False, **_kw) -> None:
            self.secret_type = secret_type; self.username = username
            self.secret = secret; self.secret_masked = secret_masked
            self.secret_format = secret_format; self.secret_hash = secret_hash
            self.realm = realm; self.service = service
            self.locations = locations or []
            self.verified = verified; super().__init__()

    class Flag(Message):
        def __init__(self, value: str, location: str, verified: bool) -> None:
            self.value = value; self.location = location
            self.verified = verified; super().__init__()

    class Service(Message):
        def __init__(self, host: str, port, service: str, app: str,
                     version: str, tech: str, os: str, hostname: str = "",
                     vhost: str = "", bind: str = "") -> None:
            self.host = host; self.port = port; self.service = service
            self.app = app; self.version = version; self.tech = tech; self.os = os
            self.hostname = hostname; self.vhost = vhost; self.bind = bind
            super().__init__()

    class Shell(Message):
        def __init__(self, session_id: str, addr: str, os_hint: str = "") -> None:
            self.session_id = session_id; self.addr = addr; self.os_hint = os_hint
            super().__init__()

    class PipelineEvent(Message):
        def __init__(self, ev: dict) -> None:
            self.ev = ev; super().__init__()

    # ─────────────────────────────────────────────────────────────────────────

    def __init__(self) -> None:
        super().__init__()
        self._is_running      = False
        self._interrupt_queue: queue.Queue = queue.Queue()
        self._control_queue: queue.Queue = queue.Queue()   # mid-agent /abort·/continue·/skip
        self._stop_flag = threading.Event()
        self._end_flag  = threading.Event()
        self._orchestrator = None   # live Orchestrator while an engagement runs (for /job)
        self._agent_held = False    # True while an agent is parked by /abort

        # Total engagement cost accumulator
        self._total_tokens: dict = {"input": 0, "output": 0, "cache_read": 0}
        self._total_cost: float  = 0.0

        # Assessment clock — accumulated *working* time (survives /pause; the gap
        # while paused is not counted). Reset when a fresh assessment starts.
        self._run_start: float | None = None   # monotonic, set while running
        self._run_accum: float = 0.0           # seconds banked from prior run stretches

        self._current_agent  = ""
        self._current_target = ""
        self._active_persona = "pentest"
        try:
            from core.config import get as _pcfg
            self._active_persona = _pcfg("active_persona", "pentest")
        except Exception:
            pass

        # Command history
        self._cmd_history: list[str] = []
        self._hist_idx: int = -1

        # Findings store (list of full finding dicts)
        self._findings: list[dict] = []

        # Activity log text for Ctrl+L modal / Ctrl+Y copy. Bounded — a long/busy
        # engagement must not grow it (or the mask-over-full-history) without limit.
        self._activity_lines: deque = deque(maxlen=_ACTIVITY_HISTORY_MAX)
        # True when the pane's last line is already blank — guards _pane_gap doubling.
        self._pane_at_blank = True
        # Ops persona: compact host map {ip → {hostname, os, ports: list[str]}}
        self._hosts_compact: dict[str, dict] = {}
        # Open leads for Suggested Commands pane (list of lead dicts)
        self._open_leads: list[dict] = []
        # Command strings for click-to-copy in suggested commands list
        self._cmd_list: list[str] = []
        # Activity store for persistence (ops persona only)
        self._activity_store = None
        self._active_op: str = ""
        self._analyst_tokens: dict = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
        # Last activity_log id seen during DB poll (for incremental load)
        self._db_poll_last_activity_id: int = 0
        self._last_db_version: int = -1
        # Chat conversation history (pentest/redteam free-form fallback)
        self._chat_history: list[dict] = []
        self._chat_lock = threading.Lock()
        # Recent (tool, command, full_output_text), newest last — so when a credential
        # or finding is recorded we can surface the exact source line + context. Bounded.
        self._recent_outputs: list[tuple[str, str, str]] = []
        # True while re-rendering a loaded assessment's saved event stream — suppresses
        # state-mutating side effects in _handle_event (render-only).
        self._replaying: bool = False
        # Command log text for COMMANDS header-click modal
        self._cmd_lines: list[str] = []

        # Manual credentials (pre-loaded via /cred add)
        self._manual_creds: list[dict] = []

        # Cred reveal map {masked → plaintext}
        self._cred_reveal: dict[str, str] = {}
        # Identity tracking: {service → list[row_key]} for per-service cap + total count
        self._identity_rows: dict[str, list[str]] = {}
        self._identity_total: int = 0

        # Static Hosts table — row keys (host:port/proto) already present
        self._host_rows: set[str] = set()
        # row_key → Textual RowKey, so updates are O(1) instead of scanning every
        # row each time (the Hosts table is touched on every state change).
        self._host_rowkeys: dict[str, object] = {}
        # Host-level facts keyed by IP, backfilled across that host's port rows
        self._host_os:   dict[str, str] = {}
        self._host_name: dict[str, str] = {}
        # Precedence: cells the agent authoritatively set (via record_service) must
        # not be overwritten by the raw nmap baseline, which re-posts every cycle.
        # row_key → set of agent-owned columns; plus IPs whose OS the agent owns.
        self._agent_cols:   dict[str, set[str]] = {}
        self._agent_os_ips: set[str] = set()
        # row_key → full (IP, Hostname, Vhost, Port, Proto, Service, Fingerprint, Tech)
        # so click-to-copy stays complete even when grouping blanks the shared cells.
        self._host_rowdata: dict[str, tuple] = {}

        # Pane sizes (adjusted with Ctrl+arrows)
        self._left_width:    int = 33   # percent, left pane horizontal share (right gets the rest)
        self._right_act_fr:  int = 7    # activity-log fraction (out of 10 shared with cmd-dialogue)
        # Left-column vertical shares (relative fr) — findings / tabs. Ctrl+Up/Down
        # grows whichever the focused widget lives in; fr is relative so the other shrinks.
        self._left_fr: dict[str, int] = {"findings": 1, "tabs": 1}

        # O(1) finding dedup: normalized_title → finding dict (same ref as in _findings)
        self._findings_title_map: dict[str, dict] = {}

        # Lock protecting pipeline state mutated from worker threads
        self._pipeline_lock = threading.Lock()

        # Current/last assessment — the single session artifact
        self._current_assessment: Optional[Assessment] = None
        self._current_assessment_path: Optional[object] = None  # Path
        self._current_assessment_dir: Optional[object] = None   # Path — per-assessment folder

        # Kept for backward compat with _cmd_report fallback
        self._last_pipeline_runs:   list = []
        self._last_pipeline_target: str  = ""

        # Saved state when pipeline halts on account limit — available for /continue
        self._pipeline_resume: Optional[dict] = None

        # Live engagement state of the running pipeline — used by /scope commands
        self._current_state: Optional[EngagementState] = None

        # Session logger for the running engagement (None when idle)
        self._session_logger: Optional[SessionLogger] = None

        # Tab-completion candidate sources
        self._known_models: list[str] = []
        self._known_agents: list[str] = []
        self._known_providers: list[str] = []

    # ── Layout ────────────────────────────────────────────────────────────────

    @property
    def _is_ops_persona(self) -> bool:
        return self._active_persona in ("pentest", "redteam")

    @property
    def _use_pipeline_layout(self) -> bool:
        """CTF-style layout (findings top, tabs bottom) when running an automated
        pipeline: pentest-ctf always, or pentest with exploitation=on + confirm=off."""
        if self._active_persona == "pentest-ctf":
            return True
        if self._active_persona == "pentest":
            from core.config import get as _cfg
            return bool(_cfg("exploitation", False)) and not bool(_cfg("confirm_exploit", True))
        return False

    def compose(self) -> ComposeResult:
        yield Static("", id="status-bar")
        with Horizontal(id="main-panes"):
            # ── Left ──────────────────────────────────────────────────────────
            with Vertical(id="left-pane"):
                if self._is_ops_persona and not self._use_pipeline_layout:
                    with TabbedContent(id="info-tabs"):
                        with TabPane("Beacons", id="tab-beacons"):
                            yield DataTable(id="beacons-table", cursor_type="row")
                        with TabPane("Hosts", id="tab-hosts"):
                            yield DataTable(id="hosts-table", cursor_type="row")
                        with TabPane("Creds", id="tab-creds"):
                            yield DataTable(id="creds-table", cursor_type="row")
                        with TabPane("Identities", id="tab-identities"):
                            yield DataTable(id="identities-table", cursor_type="row")
                        with TabPane("Findings", id="tab-findings"):
                            yield ListView(id="findings-list")
                    with Vertical(id="next-steps-container"):
                        yield Static("● SUGGESTED COMMANDS", classes="pane-header", id="next-steps-label")
                        yield ListView(id="next-steps-content")
                else:
                    yield Static("● FINDINGS", classes="pane-header")
                    yield ListView(id="findings-list")
                    with TabbedContent(id="info-tabs"):
                        with TabPane("Hosts", id="tab-hosts"):
                            yield DataTable(id="hosts-table", cursor_type="row")
                        with TabPane("Creds", id="tab-creds"):
                            yield DataTable(id="creds-table", cursor_type="row")
                        with TabPane("Identities", id="tab-identities"):
                            yield DataTable(id="identities-table", cursor_type="row")
                        # Flags tab is always built but hidden unless the CTF persona is active.
                        with TabPane("Flags", id="tab-flags"):
                            yield DataTable(id="flags-table", cursor_type="row")
            # ── Right ─────────────────────────────────────────────────────────
            with Vertical(id="right-pane"):
                yield Static("● ACTIVITY LOG  [dim](Ctrl+L view · Ctrl+Y copy)[/dim]", classes="pane-header")
                yield RichLog(id="activity-log", markup=True, highlight=False, auto_scroll=True,
                              wrap=True, max_lines=_ACTIVITY_PANE_MAX)
                with Vertical(id="cmd-dialogue"):
                    yield Static(
                        "● COMMANDS  [dim](Ctrl+D hide · click to copy)[/dim]",
                        classes="pane-header-toggle",
                        id="cmd-header",
                    )
                    yield RichLog(id="cmd-log", markup=True, highlight=False, auto_scroll=True,
                                  max_lines=_CMD_LOG_MAX)
        yield CmdInput(
            placeholder="PDTMJ-AI ›  (/ for commands · Tab to complete)",
            id="cmd-input",
            suggester=DynamicSuggester(self),
        )

    def on_mount(self) -> None:
        # Set up creds table columns — explicit keys, because add_columns()
        # auto-generates keys and string lookups like get_cell(row, "Secret")
        # would raise CellDoesNotExist.
        ct = self.query_one("#creds-table", DataTable)
        for label in ("Type", "Username", "Secret", "Format", "Location", "✓"):
            ct.add_column(label, key=label)

        # Hosts table — compact (IP/Hostname/OS/Ports) for ops personas, full detail otherwise.
        ht = self.query_one("#hosts-table", DataTable)
        if self._is_ops_persona:
            for label in ("IP", "Hostname", "OS", "Ports"):
                ht.add_column(label, key=label)
            # Beacons table (ops personas only, not pipeline layout)
            if not self._use_pipeline_layout:
                bt = self.query_one("#beacons-table", DataTable)
                for label in ("ID", "From", "OS", "Connected"):
                    bt.add_column(label, key=label)
        else:
            for label in ("IP", "Hostname", "Vhost", "OS", "Port", "Protocol", "Service", "Fingerprint", "Tech"):
                ht.add_column(label, key=label)

        # Identities table (pipeline layout) — per-service identity tracking
        try:
            it = self.query_one("#identities-table", DataTable)
            for label in ("Username", "Service", "Host", "Access", "Source"):
                it.add_column(label, key=label)
        except Exception:
            pass

        # Flags table (CTF) — columns set up; tab shown only for the CTF persona
        try:
            ft = self.query_one("#flags-table", DataTable)
            for label in ("Flag", "Where", "✓"):
                ft.add_column(label, key=label)
        except Exception:
            pass

        # Load active persona from config (belt-and-suspenders after early __init__ read)
        try:
            from core.config import get
            self._active_persona = get("active_persona", "pentest")
        except Exception:
            pass

        self._sync_flags_tab()

        # Ops persona: open activity store for persistence, load prior log
        if self._is_ops_persona:
            try:
                from core.paths import OPS_DIR
                active_op_file = OPS_DIR / ".active_op"
                if active_op_file.exists():
                    op_name = active_op_file.read_text(encoding="utf-8").strip()
                    if op_name:
                        from core.engagement_store import EngagementStore
                        self._activity_store, _, _ = EngagementStore.open_or_create(op_name)
                        self._active_op = op_name
                        prior = self._activity_store.get_activity_log()
                        if prior:
                            log = self.query_one("#activity-log", RichLog)
                            for entry in prior:
                                self._activity_lines.append(entry["message"])
                            log.write(f"[dim]─── {len(prior)} events from prior session — Ctrl+L for full history ───[/dim]")
                            self._pane_at_blank = False
                        self._db_poll_last_activity_id = self._activity_store.max_activity_id()
            except Exception:
                pass

        # Preload completion candidate pools — real models for the active provider
        # (fetched in the background; placeholder shown until it returns).
        self._seed_models_for_active_provider()
        try:
            self._known_agents = sorted(load_all_agents().keys())
        except Exception:
            self._known_agents = []
        try:
            from core.llm_client import PROVIDERS
            self._known_providers = sorted(PROVIDERS.keys())
        except Exception:
            self._known_providers = []

        self._update_status()
        self.set_interval(1.0,  self._tick_clock)  # live assessment clock
        self.set_interval(2.0, self._poll_db)      # check DB for analyst data
        self._welcome()

    # ── completion ────────────────────────────────────────────────────────────

    def _current_suggestion(self, value: str) -> Optional[str]:
        from ui.completion import suggest
        # Refresh the saved-assessment ids only when the user is actually completing
        # an /assessment load — cheap dir scan, kept off the hot path otherwise.
        assessments = (self._known_assessment_ids()
                       if value.lower().startswith("/assessment load") else None)
        return suggest(value, self._known_agents, self._known_models, assessments,
                       self._known_providers)

    def _known_assessment_ids(self) -> list[str]:
        """Saved assessment ids (newest first), parsed from the assessment folder/file
        names — for /assessment load <id> tab-completion."""
        ids: list[str] = []
        for f in self._assessment_files():
            name = f.parent.name if f.parent.name.startswith("assessment_") else f.stem
            parts = name.split("_")
            if len(parts) >= 2 and parts[0] == "assessment":
                ids.append(parts[1])
        return list(dict.fromkeys(ids))

    def action_accept_completion(self) -> None:
        try:
            inp = self.query_one("#cmd-input", CmdInput)
        except Exception:
            inp = None
        if inp is not None and self.focused is inp:
            sugg = self._current_suggestion(inp.value)
            if sugg and sugg != inp.value:
                inp.value = sugg
                inp.cursor_position = len(inp.value)
                return
        # No suggestion (or input not focused) — preserve default Tab navigation
        try:
            self.screen.focus_next()
        except Exception:
            pass

    def _capture_models(self, lines: list[str], announce: bool = True) -> None:
        """Learn model ids from `/models list` output for tab-completion. REPLACES the
        pool (so completion is a real representation of the active provider's models,
        not the previous provider's or hardcoded defaults mixed in)."""
        from ui.completion import extract_model_ids
        ids = extract_model_ids(lines)
        if ids:
            self._known_models = list(dict.fromkeys(ids))
            if announce:
                self._activity(
                    f"[dim]{len(ids)} model id(s) now available — Tab-complete after "
                    f"/agent set model <agent>[/dim]"
                )

    def _seed_models_for_active_provider(self) -> None:
        """Fetch the active provider's real model IDs in the background."""
        self._known_models = []
        self._refresh_models_async()

    @work(thread=True)
    def _refresh_models_async(self) -> None:
        """Fetch the active provider's real model IDs (network) and replace the
        completion pool — straight from the API, so local/Ollama names complete too.
        Silent on failure (no key / server down): the placeholder stays. Keeps
        Tab-complete honest without making the user run /models list."""
        try:
            from ui.commands import fetch_model_ids
            ids = fetch_model_ids("")               # "" → active provider, raw ids
            if ids:
                self._known_models = list(dict.fromkeys(ids))
        except Exception:
            pass

    # ── Input handling ────────────────────────────────────────────────────────

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        self._hist_idx = -1
        if not text:
            return
        # Keep secrets out of ↑-recallable history
        lower = text.lower()
        sensitive = lower.startswith("/key set ") or lower.startswith("/cred add ")
        if not sensitive and not (self._cmd_history and self._cmd_history[-1] == text):
            self._cmd_history.append(text)

        # / commands ALWAYS go to command handler regardless of running state
        if text.startswith("/"):
            self._log_session("operator_command", {"text": text})
            self._handle_slash(text)
        elif self._is_running:
            self._interrupt_queue.put(text)
            self._log_session("operator_command", {"text": text})
            self._activity(f"[magenta]⚡ sent to agent:[/magenta] {text}")
        else:
            self._dispatch(text)

    def _log_session(self, event_type: str, data: dict) -> None:
        """Write to the active engagement log, if one is running."""
        logger = self._session_logger
        if logger is not None:
            try:
                logger.log(event_type, data)
            except Exception:
                pass

    def action_history_prev(self) -> None:
        if not self._cmd_history:
            return
        inp = self.query_one("#cmd-input", CmdInput)
        if self._hist_idx == -1:
            self._hist_idx = len(self._cmd_history) - 1
        elif self._hist_idx > 0:
            self._hist_idx -= 1
        inp.value = self._cmd_history[self._hist_idx]
        inp.cursor_position = len(inp.value)

    def action_history_next(self) -> None:
        if not self._cmd_history or self._hist_idx == -1:
            return
        inp = self.query_one("#cmd-input", CmdInput)
        if self._hist_idx < len(self._cmd_history) - 1:
            self._hist_idx += 1
            inp.value = self._cmd_history[self._hist_idx]
        else:
            self._hist_idx = -1
            inp.value = ""
        inp.cursor_position = len(inp.value)

    def action_request_quit(self) -> None:
        # Ctrl+C copies the current text selection (Textual convention) when there
        # is one; it only falls through to quitting when nothing is selected.
        try:
            selected = self.screen.get_selected_text()
        except Exception:
            selected = None
        if selected:
            if self._copy_to_clipboard(selected):
                self._flash_status(f"Copied {len(selected)} chars")
            try:
                self.screen.clear_selection()
            except Exception:
                pass
            return

        if self._is_running:
            def _on_confirm(confirmed: bool | None) -> None:
                if confirmed:
                    self.exit()
            self.push_screen(ConfirmQuitModal(), callback=_on_confirm)
        else:
            self.exit()

    def _flash_status(self, msg: str) -> None:
        try:
            self.query_one("#status-bar", Static).update(f"[green]{msg}[/green]")
            self.set_timer(2.0, self._update_status)
        except Exception:
            pass

    def _mask_known_secrets(self, text: str) -> str:
        """Mask any RECORDED credential secret in text — for the full Ctrl+L log and
        clipboard copy. By the time this is opened the secret has been recorded, so the
        full output (which held it in the clear) renders masked."""
        st = self._current_state
        if not st:
            return text
        for c in getattr(st, "identities", []):
            s = getattr(c, "secret", "")
            if s and len(s) >= 4 and s in text:
                text = text.replace(s, getattr(c, "secret_masked", "") or _mask_val(s))
        return text

    def action_show_activity_log(self) -> None:
        masked_text = self._mask_known_secrets("\n".join(self._activity_lines))
        self.push_screen(ActivityLogModal(masked_text.splitlines()))

    def action_copy_activity_log(self) -> None:
        text = self._mask_known_secrets("\n".join(self._activity_lines))
        if self._copy_to_clipboard(text):
            n = len(self._activity_lines)
            self.query_one("#status-bar", Static).update(
                f"[green]Copied {n} lines to clipboard[/green]"
            )
            self.set_timer(2.0, self._update_status)
        else:
            self.query_one("#status-bar", Static).update(
                "[yellow]Clipboard unavailable[/yellow]"
            )
            self.set_timer(2.0, self._update_status)

    def action_toggle_cmd_dialogue(self) -> None:
        dlg = self.query_one("#cmd-dialogue")
        dlg.display = not dlg.display

    def on_click(self, event: events.Click) -> None:
        widget = getattr(event, 'widget', None)
        if widget is not None and getattr(widget, 'id', None) == 'cmd-header':
            self.push_screen(CmdLogModal("\n".join(self._cmd_lines)))

    def _os_clipboard_copy(self, text: str) -> bool:
        """Push text to the real OS clipboard via a local CLI tool.

        Returns True only when a tool actually accepted it. This is what makes
        copy work on a Kali desktop, where Textual's OSC 52 sequence frequently
        never reaches the X/Wayland clipboard. Order: Wayland → X11 → platform
        native.
        """
        import os
        import shutil
        import subprocess
        import sys

        if sys.platform == "win32":
            candidates = [["clip"]]
        elif sys.platform == "darwin":
            candidates = [["pbcopy"]]
        else:
            candidates = []
            if os.environ.get("WAYLAND_DISPLAY"):
                candidates.append(["wl-copy"])
            candidates += [
                ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"],
                ["wl-copy"],
            ]

        for cmd in candidates:
            if not shutil.which(cmd[0]):
                continue
            try:
                proc = subprocess.run(
                    cmd, input=text.encode("utf-8"),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                )
                if proc.returncode == 0:
                    return True
            except Exception:
                continue
        return False

    def copy_to_clipboard(self, text: str) -> None:
        """Override Textual's clipboard so EVERY native copy path — app text
        selection (Ctrl+C), the TextArea log modals, and row-click copy — reaches
        the desktop clipboard, not just OSC 52. Push to a local clipboard tool
        first, then still emit OSC 52 for terminals/SSH sessions that support it.
        """
        self._os_clipboard_copy(text)
        try:
            super().copy_to_clipboard(text)
        except Exception:
            pass

    def _copy_to_clipboard(self, text: str) -> bool:
        """Best-effort copy for the explicit copy actions' status flash. Reports
        True when a local tool verifiably took it; otherwise falls back to OSC 52
        (unverifiable — reported as best-effort success)."""
        if self._os_clipboard_copy(text):
            return True
        try:
            super().copy_to_clipboard(text)
            return True
        except Exception:
            return False

    # ── Pane resize ───────────────────────────────────────────────────────────

    def action_pane_shrink_left(self) -> None:
        self._left_width = max(15, self._left_width - 3)
        self.query_one("#left-pane").styles.width = f"{self._left_width}%"

    def action_pane_grow_left(self) -> None:
        self._left_width = min(75, self._left_width + 3)
        self.query_one("#left-pane").styles.width = f"{self._left_width}%"

    def action_pane_grow_right(self) -> None:
        """Ctrl+Up — grow the focused column's active section (defaults to the right)."""
        self._resize_vertical(+1)

    def action_pane_shrink_right(self) -> None:
        """Ctrl+Down — shrink the focused column's active section (defaults to the right)."""
        self._resize_vertical(-1)

    def _focused_column(self) -> str:
        """'left' or 'right' — which column the focused widget lives in. Focus usually
        sits on the command input (neither column) → default to 'right' (prior behavior)."""
        w = self.focused
        while w is not None:
            wid = getattr(w, "id", None)
            if wid == "left-pane":
                return "left"
            if wid == "right-pane":
                return "right"
            w = getattr(w, "parent", None)
        return "right"

    def _focused_left_section(self) -> str:
        """Which left-column section (findings / tabs) holds focus — for grow."""
        w = self.focused
        while w is not None:
            wid = getattr(w, "id", None)
            if wid == "findings-list":
                return "findings"
            if wid == "info-tabs":
                return "tabs"
            w = getattr(w, "parent", None)
        return "findings"

    def _resize_vertical(self, delta: int) -> None:
        if self._focused_column() == "left":
            self._resize_left_split(delta)
        else:
            self._resize_right_split(delta)

    def _resize_right_split(self, delta: int) -> None:
        self._right_act_fr = max(2, min(9, self._right_act_fr + delta))
        self.query_one("#activity-log").styles.height = f"{self._right_act_fr}fr"
        dlg = self.query_one("#cmd-dialogue")
        if delta < 0 and not dlg.display:
            dlg.display = True
        if dlg.display:
            dlg.styles.height = f"{10 - self._right_act_fr}fr"

    def _resize_left_split(self, delta: int) -> None:
        section = self._focused_left_section()
        self._left_fr[section] = max(1, min(9, self._left_fr[section] + delta))
        self.query_one("#findings-list").styles.height = f"{self._left_fr['findings']}fr"
        self.query_one("#info-tabs").styles.height     = f"{self._left_fr['tabs']}fr"

    # ── Findings list click ───────────────────────────────────────────────────

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        lid = event.list_view.id
        if lid == "findings-list":
            idx = event.list_view.index
            if idx is not None and 0 <= idx < len(self._findings):
                self.push_screen(FindingDetailModal(self._findings[idx]))
        elif lid == "next-steps-content":
            idx = event.list_view.index
            if idx is not None and 0 <= idx < len(self._cmd_list):
                cmd = self._cmd_list[idx]
                if self._copy_to_clipboard(cmd):
                    short = cmd if len(cmd) <= 60 else cmd[:57] + "..."
                    self._flash_status(f"Copied: {short}")

    # ── Creds table click (reveal) ────────────────────────────────────────────

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        # DataTables don't support text-selection, so a row click copies the row
        # (and for creds, reveals + copies the secret).
        tid = event.data_table.id
        dt  = event.data_table

        if tid == "creds-table":
            row_key = str(event.row_key.value)
            plain = self._cred_reveal.get(row_key)
            if plain is None:
                return
            current = str(dt.get_cell(event.row_key, "Secret"))
            if "*" in current:
                dt.update_cell(event.row_key, "Secret", plain, update_width=True)
            else:
                dt.update_cell(event.row_key, "Secret", mask_secret(plain), update_width=True)
            if self._copy_to_clipboard(plain):
                self._flash_status("Secret copied to clipboard")

        elif tid == "flags-table":
            flag = str(event.row_key.value)
            if self._copy_to_clipboard(flag):
                self._flash_status("Flag copied to clipboard")

        elif tid == "hosts-table":
            # Copy from _host_rowdata (full values) so a grouped/blanked sibling row
            # still yields the complete IP/Hostname/vhost line.
            data = self._host_rowdata.get(str(event.row_key.value))
            if data is None:
                try:
                    data = dt.get_row(event.row_key)
                except Exception:
                    return
            text = "  ".join(str(c) for c in data if str(c))
            if text and self._copy_to_clipboard(text):
                self._flash_status("Host row copied to clipboard")

    # ── Slash command handler ─────────────────────────────────────────────────

    def _handle_slash(self, text: str) -> None:
        # Special case: /key set with no args → open masked modal
        if text.strip().lower() == "/key set":
            self._open_key_set_modal()
            return

        # Special case: /cred add — handled by app to update creds table
        from ui.commands import parse
        parsed = parse(text)
        if parsed and parsed[0] == "/cred add":
            lines, success, cred = handle_cred_add(parsed[1])
            if success and cred:
                self._manual_creds.append(cred)
                self._show_cred_in_table(cred, source="manual")
                # Manual creds are seeded into state only at engagement creation. Added
                # mid-run, they'd never reach the running agent — inject them live so a
                # cred handed to an in-flight engagement becomes an actionable lead now.
                if self._current_state is not None:
                    self._current_state.add_identity(
                        username=cred.get("username"),
                        secret=cred.get("secret", ""),
                        secret_type=cred.get("cred_type", "password"),
                        service=cred.get("service", ""),
                        location=cred.get("location", "") or cred.get("service", ""),
                        source_agent="operator", verified=False,
                    )
            self._show_cmd_output(lines, success)
            return

        # /cred list — number every credential on the board (operator + agent)
        if parsed and parsed[0] == "/cred list":
            self._show_cmd_output(self._cred_list_lines(), True)
            return

        # /cred remove <n> — pull ANY credential, including an agent-recorded one
        if parsed and parsed[0] == "/cred remove":
            self._cred_remove(parsed[1])
            return

        # /cred clear
        if parsed and parsed[0] == "/cred clear":
            self._manual_creds.clear()
            if self._current_state is not None:
                self._current_state.identities.clear()
            self._refresh_creds_table()
            self._show_cmd_output(["Credentials cleared."], True)
            return

        # /identity list [service] — show discovered identities
        if parsed and parsed[0] == "/identity list":
            if self._current_state is None:
                self._show_cmd_output(["No engagement running."], False)
            elif parsed[1]:
                lines = self._identity_list_for_service(parsed[1][0])
                self._show_cmd_output(lines, True)
            else:
                # Summary: count per service
                if not self._identity_rows:
                    self._show_cmd_output(["No identities discovered yet."], False)
                else:
                    lines = [f"Discovered identities ({self._identity_total} total):", ""]
                    for svc, rows in sorted(self._identity_rows.items()):
                        lines.append(f"  {svc:<20s}  {len(rows)} identities")
                    lines += ["", "Use /identity list <service> for the full list."]
                    self._show_cmd_output(lines, True)
            return

        # /scope add — approve a target for agent followups (running engagement)
        if parsed and parsed[0] == "/scope add":
            if not parsed[1]:
                self._show_cmd_output(["Usage: /scope add <target>"], False)
            elif self._current_state is None:
                self._show_cmd_output(
                    ["No engagement running. Scope is seeded from the target when a run starts."],
                    False,
                )
            else:
                for t in parsed[1]:
                    self._current_state.add_scope(t)
                self._show_cmd_output(
                    [f"Scope expanded: {', '.join(parsed[1])}",
                     "Agents may now queue followups against it."],
                    True,
                )
            return

        # /scope remove — take a target out of scope (and keep it out)
        if parsed and parsed[0] == "/scope remove":
            if not parsed[1]:
                self._show_cmd_output(["Usage: /scope remove <target>"], False)
            elif self._current_state is None:
                self._show_cmd_output(["No engagement running."], False)
            else:
                removed, missing = [], []
                for t in parsed[1]:
                    (removed if self._current_state.remove_scope(t) else missing).append(t)
                lines = []
                if removed:
                    lines.append(f"Removed from scope: {', '.join(removed)}")
                    lines.append("Agents will no longer act against it; it is now excluded.")
                    for t in removed:
                        # Non-compact layout: row keys are "ip:port/proto:vhost"
                        to_drop = [rk for rk in list(self._host_rows) if rk.startswith(f"{t}:")]
                        for rk in to_drop:
                            self._remove_host_row(rk)
                        # Compact layout (ops): row key is bare IP
                        if t in self._hosts_compact:
                            del self._hosts_compact[t]
                            try:
                                self.query_one("#hosts-table", DataTable).remove_row(t)
                            except Exception:
                                pass
                if missing:
                    lines.append(f"Not in scope (now excluded anyway): {', '.join(missing)}")
                self._show_cmd_output(lines, bool(removed))
            return

        # /scope list
        if parsed and parsed[0] == "/scope list":
            if self._current_state is None:
                self._show_cmd_output(["No engagement running."], False)
            else:
                lines = ["Approved scope:", ""] + [
                    f"  {t}" for t in self._current_state.scope_targets
                ]
                if self._current_state.out_of_scope:
                    lines += ["", "Excluded (out of scope):", ""] + [
                        f"  {t}" for t in self._current_state.out_of_scope
                    ]
                self._show_cmd_output(lines, True)
            return

        # /job [list] | /job kill <id> — inspect / terminate background jobs.
        # parsed[0] may be "/job", "/job list", or "/job kill" (subcommands are
        # registered paths); fold the sub back in with the trailing args.
        if parsed and parsed[0].split()[0] == "/job":
            sub_tokens = parsed[0].split()[1:]
            self._handle_job_command(sub_tokens + list(parsed[1]))
            return

        # /abort — hard-stop the current agent: kill every in-flight process and
        # park the agent for guidance (then /continue this agent or /skip to next).
        if parsed and parsed[0] == "/abort":
            if not self._is_running or self._orchestrator is None:
                self._show_cmd_output(["No engagement running."], False)
            elif self._agent_held:
                self._show_cmd_output(["Agent already held — type guidance, then "
                                       "/continue or /skip."], False)
            else:
                from core.config import get as _cfg_get
                exempt = _cfg_get("kill_exempt_tools", []) or []
                res = self._orchestrator._procs.kill_all(exempt=exempt)
                killed, skipped = res["killed"], res["skipped"]
                self._control_queue.put("abort")
                self._agent_held = True
                skip_note = f"; left {', '.join(skipped)} running (exempt)" if skipped else ""
                self._activity(f"  [red]■ /abort — {killed} process(es) killed{skip_note}; agent held[/red]")
                lines = [f"Aborted: {killed} in-flight process(es) terminated."]
                if skipped:
                    lines.append(f"Left running (kill-exempt): {', '.join(skipped)} — "
                                 f"use /job kill <id> to stop one explicitly.")
                lines += ["Agent is held. Type your correction, then:",
                          "  [cyan]/continue[/cyan] — resume THIS agent with your guidance",
                          "  [cyan]/skip[/cyan]     — abandon it and move to the next agent"]
                self._show_cmd_output(lines, True)
            return

        # /skip — abandon a held agent and advance the pipeline to the next one
        if parsed and parsed[0] == "/skip":
            if not self._agent_held:
                self._show_cmd_output(["Nothing to skip — no agent is held (/abort first)."], False)
            else:
                self._control_queue.put("skip")
                self._agent_held = False
                self._show_cmd_output(["Skipping agent — advancing to the next."], True)
            return

        # /pause — temporarily pause the engagement; resume with /continue
        if parsed and parsed[0] == "/pause":
            if not self._is_running:
                self._show_cmd_output(["No engagement running."], False)
            else:
                self._stop_flag.set()
                self._interrupt_queue.put("/pause — finish your current action then pause.")
                self._show_cmd_output(
                    ["Engagement will pause after the current agent finishes.",
                     "Type [bold cyan]/continue[/bold cyan] to resume where it left off."],
                    True,
                )
            return

        # /end — stop pipeline, run always_last, generate report
        if parsed and parsed[0] == "/end":
            if self._is_running:
                self._end_flag.set()
                self._interrupt_queue.put("/end — wrap up your current action. The engagement is ending.")
                self._show_cmd_output(
                    ["Pipeline will stop after the current agent.",
                     "Reporting agents will run and a report will be generated."],
                    True,
                )
            elif self._pipeline_resume or (self._current_assessment and self._current_assessment.runs):
                # Halted (quota/pause/cap) — finalize from work done, no resume needed.
                self._finalize_halted_engagement()
            else:
                self._show_cmd_output(["No pipeline running, and nothing to finalize."], False)
            return

        # /continue — release a held agent (after /abort), else resume a paused
        # pipeline / one halted by an account limit.
        if parsed and parsed[0] == "/continue":
            if self._agent_held:
                self._control_queue.put("resume")
                self._agent_held = False
                self._activity("[green]▶ Resuming agent with your guidance.[/green]")
                self._show_cmd_output(["Resuming the held agent with your guidance."], True)
            elif self._is_running:
                self._show_cmd_output(["Pipeline is already running."], False)
            else:
                with self._pipeline_lock:
                    r = self._pipeline_resume
                    self._pipeline_resume = None
                if r:
                    self._show_cmd_output(["Resuming engagement…"], True)
                    self._activity("[cyan]↺ Resuming engagement after account limit.[/cyan]")
                    self._run_pipeline(r["brief"], _resume_from=r)
                else:
                    self._show_cmd_output(["Nothing to resume. Start a new run instead."], False)
            return

        # /report — bare: generate HTML now; regen: re-synthesize a loaded assessment.
        # (Auto-reporting toggle moved to /config reporting.)
        if parsed and parsed[0] == "/report":
            arg = (parsed[1][0].lower() if parsed[1] else "")
            if arg in ("on", "off", "true", "false", "enable", "disable",
                       "enabled", "disabled", "yes", "no", "0", "1"):
                self._show_cmd_output(
                    ["Auto-reporting is now set via /config reporting "
                     f"{'on' if arg in ('on','true','enable','enabled','yes','1') else 'off'}.",
                     "  /report (no arg) still renders a report now; /report regen re-synthesizes."],
                    False)
            elif arg in ("regen", "resynth", "resynthesize", "synth", "new"):
                # Re-run the report AGENT (LLM) against a loaded assessment's findings
                # and write a fresh narrative report — recovers a full write-up from a
                # saved assessment without re-running the engagement.
                if self._is_running:
                    self._show_cmd_output(["An engagement is running — finish it first."], False)
                elif not (self._current_assessment and self._current_assessment.runs
                          and self._current_assessment.merged_findings()):
                    self._show_cmd_output(
                        ["No loaded assessment with findings to re-synthesize.",
                         "Run [cyan]/assessment load <id>[/cyan] first, then /report regen."], False)
                else:
                    self._resynthesize_report()
            else:
                self._cmd_report()
            return

        # /analyst — settings view or status
        if parsed and parsed[0] == "/analyst":
            lines, ok = handle_analyst(list(parsed[1]))
            self._show_cmd_output(lines, ok)
            return

        # /ioc add|list|remove — manual IOC tracking
        if parsed and parsed[0].startswith("/ioc"):
            sub_tokens = parsed[0].split()[1:]
            lines, ok = handle_ioc(sub_tokens + list(parsed[1]))
            self._show_cmd_output(lines, ok)
            return

        # /endop — stop daemon, mark op ended, clear sentinel files, exit TUI
        if parsed and parsed[0] == "/endop":
            if self._is_running:
                self._show_cmd_output(
                    ["An engagement is running — /pause or /end it first."], False)
                return
            lines, ok = handle_endop(app=self)
            self._show_cmd_output(lines, ok)
            return

        # /clear — clear the command output pane (+ activity log if /clear log)
        if parsed and parsed[0] in ("/clear", "/clear log"):
            self.query_one("#cmd-log", RichLog).clear()
            if parsed[0] == "/clear log":
                self.query_one("#activity-log", RichLog).clear()
                self._activity_lines.clear()
                self._pane_at_blank = True
            return

        # /assessment list|load|new — manage saved assessments
        if parsed and parsed[0] in ("/assessment list", "/assessment load", "/assessment new"):
            sub = parsed[0].split()[1]
            if sub == "list":
                self._list_runs()
            elif sub == "load":
                if not parsed[1]:
                    self._show_cmd_output(
                        ["Usage: /assessment load <assessment-id>",
                         "Run [cyan]/assessment list[/cyan] to see saved assessments."], False)
                else:
                    self._cmd_load(parsed[1][0])
            elif sub == "new":
                if self._is_running:
                    self._show_cmd_output(["An engagement is running — /pause or /end it first."], False)
                else:
                    self._reset_assessment_view(full=True)
                    self._show_cmd_output(["Board cleared. Run a target to start a fresh assessment."], True)
            return

        # /exit and /quit
        if parsed and parsed[0] in ("/exit", "/quit"):
            self.action_request_quit()
            return

        # Block state-changing commands while an engagement is running
        if self._is_running and parsed:
            _blocked = {
                "/persona set": "Cannot change persona while an engagement is running. /pause or /end first.",
                "/op start":    "Cannot start an op while an engagement is running. /pause or /end first.",
            }
            if parsed[0] in _blocked:
                self._show_cmd_output([_blocked[parsed[0]]], False)
                return

        result = cmd_dispatch(text)
        if result is None:
            self._show_cmd_output([f"Not a command: {text!r}"], False)
            return
        lines, success = result[0], result[1]
        self._show_cmd_output(lines, success)

        # Sync app state for commands that change it
        if success and parsed:
            if parsed[0] == "/op start":
                # Re-bind the activity store to the newly started op
                try:
                    op_name = (OPS_DIR / ".active_op").read_text().strip()
                    if op_name:
                        from core.engagement_store import EngagementStore as _ES
                        if self._activity_store is not None:
                            try:
                                self._activity_store.close()
                            except Exception:
                                pass
                        self._activity_store, _, _ = _ES.open_or_create(op_name)
                        self._active_op = op_name
                        # Load chat history from DB for continuity across sessions
                        with self._chat_lock:
                            self._chat_history = self._activity_store.load_chat_history(limit=20)
                        # Start poll cursor after existing rows so we only see new analyst output
                        self._db_poll_last_activity_id = self._activity_store.max_activity_id()
                except Exception as _e:
                    self._activity(f"[yellow]Warning: could not bind activity store: {_e}[/yellow]")
                self._update_status()
            elif parsed[0] == "/persona set" and parsed[1]:
                with self._chat_lock:
                    self._chat_history.clear()
                if self._activity_store is not None:
                    try:
                        self._activity_store.clear_chat_history()
                    except Exception:
                        pass
                prev = self._active_persona
                self._active_persona = parsed[1][0].lower()
                # Rebuild layout when crossing the ops/pipeline boundary;
                # always clear stale display state from the previous persona.
                prev_ops = prev in ("pentest", "redteam")
                new_ops  = self._is_ops_persona
                prev_pipeline = prev == "pentest-ctf"
                new_pipeline  = self._use_pipeline_layout
                if (prev_ops != new_ops) or (prev_pipeline != new_pipeline):
                    self._rebuild_left_pane()
                else:
                    self._clear_display_state()
                    self._sync_flags_tab()
                self._update_status()
            elif parsed[0] == "/provider set":
                self._update_status()
                # the new provider has its own models — refresh the completion pool
                self._seed_models_for_active_provider()
            elif parsed[0] == "/models":
                # populate completion from the active provider's raw ids
                self._refresh_models_async()

    def _open_key_set_modal(self) -> None:
        def on_dismiss(key: str | None) -> None:
            if key:
                from ui.commands import handle_key_set
                # split so the modal also accepts "<provider> <key>" (e.g. local)
                lines, success = handle_key_set(key.split())
                self._show_cmd_output(lines, success)
            else:
                self._show_cmd_output(["Key entry cancelled."], False)
        self.push_screen(KeySetModal(), callback=on_dismiss)

    def _show_cmd_output(self, lines: list[str], success: bool) -> None:
        """Show command output in the command dialogue pane."""
        dlg = self.query_one("#cmd-dialogue")
        dlg.display = True
        log = self.query_one("#cmd-log", RichLog)
        ts  = datetime.now(timezone.utc).strftime("%H:%M:%S")
        color = "green" if success else "yellow"
        icon  = "✓" if success else "!"
        log.write(f"[dim]{ts}[/dim]  [{color}]{icon}[/{color}]")
        self._cmd_lines.append(f"{ts}  {icon}")
        for line in lines:
            log.write(f"  {line}")
            self._cmd_lines.append(f"  {line}")
        log.write("")
        self._cmd_lines.append("")

    # ── /job — inspect / kill background jobs ─────────────────────────────────

    _JOB_STATUS_STYLE = {
        "running": "[cyan]● running[/cyan]",
        "done":    "[green]✓ done[/green]",
        "failed":  "[yellow]✗ failed[/yellow]",
        "killed":  "[red]✖ killed[/red]",
    }

    def _handle_job_command(self, args: list[str]) -> None:
        orch = self._orchestrator
        if orch is None:
            self._show_cmd_output(["No engagement running — no jobs."], False)
            return
        sub = (args[0].lower() if args else "list")

        if sub == "kill":
            if len(args) < 2:
                self._show_cmd_output(["Usage: /job kill <id>   (or /job kill all)"], False)
                return
            if args[1].lower() == "all":
                res = orch._jobs.kill_all()
                self._activity(
                    f"  [red]✖ killed all jobs:[/red] {res.get('jobs', 0)} job(s), "
                    f"{res.get('processes', 0)} process(es) terminated")
                self._show_cmd_output(
                    [f"Killed all running jobs — {res.get('jobs', 0)} job(s), "
                     f"{res.get('processes', 0)} process(es) terminated."], True)
                return
            job_id = args[1]
            res = orch._jobs.kill(job_id)
            if res.get("ok"):
                self._activity(
                    f"  [red]✖ job killed:[/red] {markup_escape(res.get('label', ''))} "
                    f"[dim](job {job_id}, {res.get('processes', 0)} process(es) terminated)[/dim]"
                )
                self._show_cmd_output(
                    [f"Killed job {job_id} ({res.get('label', '')}) — "
                     f"{res.get('processes', 0)} process(es) terminated."], True)
            else:
                self._show_cmd_output([res.get("error", "kill failed")], False)
            return

        # default: list running jobs + the last few finished ones
        jobs = orch._jobs.list_active(finished_tail=3)
        if not jobs:
            self._show_cmd_output(["No background jobs running."], True)
            return
        lines = []
        for j in jobs:
            status = self._JOB_STATUS_STYLE.get(j["status"], j["status"])
            info = markup_escape(j.get("info", ""))
            row = (f"[bold]{j['id']}[/bold]  {markup_escape(j['label'])}  {status}  "
                   f"[dim]{j['runtime_s']:.0f}s[/dim]")
            if info:
                row += f"  [dim]{info}[/dim]"
            if j["status"] == "failed" and j.get("error"):
                row += f"  [yellow]{markup_escape(str(j['error']))[:60]}[/yellow]"
            lines.append(row)
        running = sum(1 for j in jobs if j["status"] == "running")
        lines.append("")
        lines.append(f"[dim]{running} running · kill one with [/dim][cyan]/job kill <id>[/cyan]")
        self._show_cmd_output(lines, True)

    # ── Command dispatch (non-slash) ──────────────────────────────────────────

    def _dispatch(self, text: str) -> None:
        from ui.intent import parse_intent
        intent = parse_intent(text)
        if intent is None:
            # The regex parser only understands network targets. Fall back to
            # the Haiku router for everything else (file paths, RE/code audits,
            # free-form phrasing) — it runs in a worker so the UI never blocks.
            if self._active_persona in ("pentest", "redteam") and not self._is_running:
                self._chat_llm(text)
            elif len(text.split()) >= 2:
                self._classify_and_run(text)
            else:
                self._activity(f"[red]Unrecognized:[/red] {text!r}  [dim](/ for commands, help for usage)[/dim]")
            return

        action = intent["action"]

        if action == "quit":
            self.exit()
        elif action == "help":
            self._show_help()
        elif action == "list_runs":
            self._list_runs()
        elif action == "list_agents":
            self._show_cmd_output(*self._cmd_agent_list())
        elif action == "list_models":
            lines, ok = self._cmd_model_list()
            self._show_cmd_output(lines, ok)
            if ok:
                self._refresh_models_async()   # populate completion from raw ids
        elif action == "report":
            self._make_report(intent["run_id"])
        elif action in ("pipeline", "run"):
            if self._active_persona == "redteam":
                self._chat_llm(text)
                return
            if self._is_running:
                self._activity("[yellow]Already running. Type without / to send instructions to the agent.[/yellow]")
                return
            target = intent["target"]
            obj    = intent.get("objective")
            if action == "pipeline":
                from core.intake import brief_from_intent
                brief  = brief_from_intent(intent, text)
                phases = brief.allowed_phases
                self._activity(
                    f"[cyan]Engagement →[/cyan] {target}"
                    + (f"  [dim]phases: {', '.join(phases)}[/dim]")
                    + (f"  [dim]persona: {self._active_persona}[/dim]" if self._active_persona != "pentest" else "")
                )
                self._run_pipeline(brief)
            else:
                agent = intent["agent"]
                self._activity(f"[cyan]Run →[/cyan] {agent} on {target}")
                self._run_single(target, agent, obj)

    @work(thread=True)
    def _classify_and_run(self, text: str) -> None:
        """LLM intake for free-form requests the regex parser can't handle.

        Extracts a full engagement brief — targets, scope exclusions, creds,
        tech context, focus areas — then starts the engagement.
        """
        try:
            from core.intake import classify_brief
            brief = classify_brief(text)
        except Exception as e:
            self.post_message(PentestApp.Activity(
                f"[red]Could not classify request:[/red] {e}  [dim](/ for commands, help for usage)[/dim]"
            ))
            return

        if not brief.primary_target or self._active_persona == "redteam":
            if self._active_persona in ("pentest", "redteam"):
                self._chat_llm(text)
            else:
                self.post_message(PentestApp.Activity(
                    f"[yellow]No target found in request.[/yellow] {brief.rationale}"
                ))
            return

        extras = []
        if brief.out_of_scope:
            extras.append(f"excl: {', '.join(brief.out_of_scope)}")
        if brief.credentials:
            extras.append(f"{len(brief.credentials)} cred(s)")
        if brief.focus_areas:
            extras.append(f"focus: {', '.join(brief.focus_areas)}")
        extra_str = f"  [dim]{' · '.join(extras)}[/dim]" if extras else ""

        self.post_message(PentestApp.Activity(
            f"[cyan]Engagement →[/cyan] {brief.primary_target}  "
            f"[dim]{brief.category} · phases: {', '.join(brief.allowed_phases)}[/dim]{extra_str}"
        ))

        def _start() -> None:
            if self._is_running:
                self._activity("[yellow]Already running — request ignored.[/yellow]")
                return
            self._run_pipeline(brief)

        self.call_from_thread(_start)

    _CHAT_SYSTEM = (
        "You are an expert red team advisor embedded in a live operation. "
        "Answer concisely and tactically. "
        "NEVER use web search with target IPs, hostnames, discovered credentials, "
        "or anything that could reveal the operation to external services. "
        "Public CVEs, tool usage, and general techniques only.\n\n"
        "WEB SEARCH DISCIPLINE: Stay focused on the specific question asked. "
        "Do not branch into tangential topics, background reading, or "
        "'while we're at it' searches. One query per discrete fact needed. "
        "Stop searching as soon as you have enough to answer — do not "
        "corroborate across multiple sources unless accuracy is critical. "
        "Summarize findings immediately; do not queue more searches to "
        "'round out' an answer that is already sufficient."
    )

    def _build_chat_state(self) -> str:
        """Build engagement state summary for chat context."""
        if self._activity_store is None:
            return ""
        s = self._activity_store
        lines: list[str] = []
        try:
            st = s.get_analyst_state()
            if st:
                lines.append(f"Frontier: {st.get('frontier', 'recon')}")
                pic = st.get("op_picture", "")
                if pic:
                    lines.append(f"Op picture: {pic}")

            hosts = s.load_hosts()
            if hosts:
                lines.append(f"\nHosts ({len(hosts)}):")
                for h in hosts[:20]:
                    ports = ",".join((h.get("open_ports") or [])[:10])
                    lines.append(f"  {h['ip']}  hostname={h.get('hostname','')}  os={h.get('os','')}  ports={ports}")

            idents = s.load_identities()
            if idents:
                lines.append(f"\nIdentities ({len(idents)}):")
                for ident in idents[:20]:
                    d = ident.model_dump()
                    locs = ", ".join(d.get("locations", []))
                    lines.append(f"  {d.get('username','')}:{d.get('secret','')} type={d.get('secret_type','')} realm={d.get('realm','')} locs={locs}")

            findings = s.load_findings()
            if findings:
                lines.append(f"\nFindings ({len(findings)}):")
                for f in findings[:20]:
                    d = f.model_dump()
                    lines.append(f"  [{d.get('severity','info')}] {d.get('title','')} — {d.get('target','')}")

            leads = s.load_leads()
            if leads:
                lines.append(f"\nOpen leads ({len(leads)}):")
                for l in leads[:10]:
                    lines.append(f"  [{l.get('reach_level','')}] {l.get('description','')}")

        except Exception:
            pass
        if not lines:
            return "No engagement state available yet."
        return "CURRENT ENGAGEMENT STATE:\n" + "\n".join(lines)

    # Tools available to the chat LLM (redteam + pentest suggestion mode).
    # Research + local file I/O only — no command execution, no scanning.
    _CHAT_TOOL_NAMES = ("web_search", "fetch_url", "read_file", "write_file")

    @staticmethod
    def _chat_tools() -> tuple[list[dict], dict]:
        """Load chat-allowed tools once, return (schemas, {name: func})."""
        import importlib
        schemas, funcs = [], {}
        for mod_path, func_name in (
            ("tools.web_search", "web_search"),
            ("tools.fetch_url", "fetch_url"),
            ("tools.read_file", "read_file"),
            ("tools.write_file", "write_file"),
        ):
            mod = importlib.import_module(mod_path)
            schemas.append(mod.TOOL_DEFINITION)
            funcs[mod.TOOL_DEFINITION["name"]] = getattr(mod, func_name)
        return schemas, funcs

    def _track_chat_usage(self, response, model: str) -> None:
        """Accumulate token usage from a chat LLM response."""
        usage = getattr(response, "usage", None)
        if not usage:
            return
        from core.pricing import estimate_cost
        in_tok  = getattr(usage, "input_tokens", 0)
        out_tok = getattr(usage, "output_tokens", 0)
        cr_tok  = getattr(usage, "cache_read_input_tokens", 0)
        cw_tok  = getattr(usage, "cache_creation_input_tokens", 0)
        cost    = estimate_cost(model, in_tok, out_tok, cr_tok, cw_tok)
        self._total_tokens["input"]      += in_tok
        self._total_tokens["output"]     += out_tok
        self._total_tokens["cache_read"] += cr_tok
        self._total_cost                 += cost
        self._store_persist("add_token_usage", "chat", in_tok, out_tok, cr_tok, cw_tok, cost)
        self._update_status()

    @work(thread=True)
    def _chat_llm(self, text: str) -> None:
        """Free-form LLM chat with tool access (research + file I/O)."""
        import json as _json
        from core.llm_client import LLMClient
        from core.config import get as _cfg_get, get_global_model

        _MAX_TOOL_ROUNDS = 30

        try:
            op = ""
            try:
                op = (OPS_DIR / ".active_op").read_text().strip()
            except Exception:
                pass
            context = f"Persona: {self._active_persona}"
            if op:
                context += f"  |  Active op: {op}"

            state_block = self._build_chat_state()
            system = self._CHAT_SYSTEM + f"\n\n{context}\n\n{state_block}"

            self._activity(f"[bold]You:[/bold] {text}", cap=False)

            with self._chat_lock:
                self._chat_history.append({"role": "user", "content": text})
                messages = list(self._chat_history[-20:])
            self._store_persist("add_chat_message", "user", text)

            model = get_global_model() or "claude-sonnet-4-6"
            client = LLMClient()
            tool_schemas, tool_funcs = self._chat_tools()

            used_tools = False
            for _round in range(_MAX_TOOL_ROUNDS):
                response = client.run(
                    model=model,
                    system=system,
                    messages=messages,
                    tools=tool_schemas,
                    max_tokens=8192,
                )
                self._track_chat_usage(response, model)

                tool_use_blocks = [b for b in response.content if getattr(b, "type", None) == "tool_use"]

                if not tool_use_blocks:
                    break

                used_tools = True
                # Surface reasoning text alongside tool calls (mid-loop only)
                reasoning = "\n".join(
                    b.text.strip() for b in response.content
                    if getattr(b, "type", None) == "text" and b.text.strip()
                )
                if reasoning:
                    self._activity(f"[bold cyan]AI:[/bold cyan] {reasoning}", cap=False)

                # Execute tools and build results
                messages.append({"role": "assistant", "content": response.content})
                tool_results = []
                for tb in tool_use_blocks:
                    fn = tool_funcs.get(tb.name)
                    if fn is None:
                        result = {"error": f"unknown tool: {tb.name}"}
                    else:
                        if tb.name == "web_search":
                            q = tb.input.get("query", "")
                            self._activity(f"[dim]🔍 Searching web for:[/dim] {q}")
                        elif tb.name == "fetch_url":
                            self._activity(f"[dim]🌐 Fetching:[/dim] {tb.input.get('url', '')[:120]}")
                        else:
                            self._activity(f"[dim]⚙ {tb.name}({_json.dumps(tb.input, default=str)[:200]})[/dim]")
                        try:
                            result = fn(**tb.input)
                        except Exception as e:
                            result = {"error": str(e)}
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tb.id,
                        "content": _json.dumps(result, default=str),
                    })
                messages.append({"role": "user", "content": tool_results})
            else:
                self._activity("[yellow]Tool loop limit reached[/yellow]")

            # Final reply — only from the terminal response (no tools),
            # or skip display if the loop exhausted (text already shown mid-loop).
            reply = "\n".join(
                b.text.strip() for b in response.content
                if getattr(b, "type", None) == "text" and b.text.strip()
            )
            # Display only if we broke out of the loop (final text-only response)
            if reply and not (used_tools and _round + 1 >= _MAX_TOOL_ROUNDS):
                self._activity(f"[bold cyan]AI:[/bold cyan] {reply}", cap=False)
            # Always save to chat history
            if reply:
                with self._chat_lock:
                    self._chat_history.append({"role": "assistant", "content": reply})
                self._store_persist("add_chat_message", "assistant", reply)

        except Exception as e:
            self.post_message(PentestApp.Activity(f"[red]Chat error:[/red] {e}"))

    def _cmd_agent_list(self) -> tuple[list[str], bool]:
        from ui.commands import handle_agent_list
        return handle_agent_list()

    def _cmd_model_list(self, provider: str = "") -> tuple[list[str], bool]:
        from ui.commands import handle_models_list
        return handle_models_list(provider)      # "" → active provider

    # ── UI helpers ────────────────────────────────────────────────────────────

    def _activity(self, msg: str, cap: bool = True) -> None:
        # Goes to BOTH the pane and the full log (Ctrl+L). Headers, reasoning, tool
        # summaries, findings, the surfaced evidence cluster. cap=False keeps the pane
        # line uncapped (LLM reasoning — the operator wants the whole thought).
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        shown = _pane_cap(msg) if cap else msg
        formatted = f"[dim]{ts}[/dim]  {shown}"
        self._activity_lines.append(f"[dim]{ts}[/dim]  {msg}")  # full markup → Ctrl+L
        self.query_one("#activity-log", RichLog).write(formatted)
        self._pane_at_blank = False
        if self._activity_store is not None:
            from core.engagement_store import safe_store_call
            # add_activity returns row_id — call directly with retry for the return value
            for _attempt in range(2):
                try:
                    row_id = self._activity_store.add_activity(ts, formatted)
                    self._db_poll_last_activity_id = max(self._db_poll_last_activity_id, row_id)
                    break
                except Exception as exc:
                    if _attempt == 1:
                        logging.getLogger(__name__).warning("add_activity failed: %s", exc)

    def _store_persist(self, method: str, *args, **kwargs) -> bool:
        """Retry-once wrapper for activity store writes."""
        from core.engagement_store import safe_store_call
        return safe_store_call(
            self._activity_store, method, *args,
            warn_cb=lambda msg: self.post_message(
                PentestApp.Activity(f"  [bold yellow]warn:[/bold yellow] {msg}")),
            **kwargs)

    def _pane_only(self, msg: str) -> None:
        """Pane only — for the at-a-glance distilled view. Not added to the Ctrl+L log
        (the FULL output goes there via _detail_only, so the log isn't a duplicate)."""
        self.query_one("#activity-log", RichLog).write(f"  {_pane_cap(msg)}")
        self._pane_at_blank = False

    def _pane_gap(self) -> None:
        # One trailing blank line for breathing room; never two in a row.
        if not self._pane_at_blank:
            self.query_one("#activity-log", RichLog).write("")
            self._pane_at_blank = True

    def _detail_only(self, text: str) -> None:
        """Full-log only (Ctrl+L) — the complete tool output, never rendered to the
        pane. This is the 'full output for the log, not the pane' split."""
        for ln in str(text).splitlines():
            self._activity_lines.append(f"        {markup_escape(ln)}")

    def _update_status(self) -> None:
        persona_str = f"  [dim]persona: {self._active_persona}[/dim]" if self._active_persona else ""
        op_str = f"  [bold yellow]{self._active_op}[/bold yellow]" if self._active_op else ""

        # Assessment clock, shown inline in the status bar.
        elapsed = self._elapsed_seconds()
        # Plain single-width marker — the stopwatch emoji (⏱) is double-width and
        # clips in many terminals.
        clock_str = (f"  [yellow]▸ {self._fmt_elapsed(elapsed)}[/yellow]"
                     if (self._is_running or elapsed > 0) else "")

        # Token + cost — compact, inline on the left right after the timer.
        # Merge TUI chat tokens + analyst (daemon) tokens from DB
        tok = self._total_tokens
        at = self._analyst_tokens
        total_in  = tok["input"]  + at.get("input_tokens", 0)
        total_out = tok["output"] + at.get("output_tokens", 0)
        total_cost = self._total_cost + at.get("cost_usd", 0.0)
        if total_in or total_out:
            from core.config import get as _cfg_get
            free_api = _cfg_get("active_provider", "anthropic") == "openrouter"
            cost_label = (
                f"~${total_cost:.4f} (free api)"
                if free_api else
                f"~${total_cost:.4f}"
            )
            tokens_str = (
                f"  [dim]{self._kfmt(total_in)}↑ {self._kfmt(total_out)}↓"
                + (f" {self._kfmt(tok['cache_read'])}⟳" if tok["cache_read"] else "")
                + f"  [bold]{cost_label}[/bold][/dim]"
            )
        else:
            tokens_str = ""

        # Agent shown without the redundant "pentest/" namespace (persona already shows it).
        agent_disp = self._current_agent.split("/")[-1] if self._current_agent else ""

        def _build(tgt: str) -> str:
            if self._is_running:
                st = (f"[green]▶ {agent_disp}[/green] [dim]→ {tgt}[/dim]" if tgt
                      else f"[green]▶ {agent_disp}[/green]")
            else:
                st = "" if self._active_op else "[dim]idle[/dim]"
            return (f"[bold cyan]PDTMJ-AI[/bold cyan]{persona_str}{op_str}  "
                    f"{st}{clock_str}{tokens_str}")

        width = max(self.size.width - 2, 20)   # -2 for the bar's padding

        target = self._current_target
        left = _build(target)
        lw = len(_strip_markup(left))
        # If the breadcrumb would overflow, trim the target (not the timer/tokens).
        if lw > width and target:
            over = lw - width
            keep = max(0, len(target) - over - 1)
            target = (target[:keep] + "…") if keep > 0 else "…"
            left = _build(target)

        bar = self.query_one("#status-bar", Static)
        bar.update(left)

    def _elapsed_seconds(self) -> float:
        import time
        live = (time.monotonic() - self._run_start) if self._run_start is not None else 0.0
        return self._run_accum + live

    @staticmethod
    def _kfmt(n: int) -> str:
        """Compact token count: 512934 → 513k, 1294044 → 1.3M."""
        if n >= 1_000_000:
            return f"{n / 1_000_000:.1f}M"
        if n >= 1_000:
            return f"{n // 1000}k"
        return str(n)

    @staticmethod
    def _fmt_elapsed(secs: float) -> str:
        s = int(secs)
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        if h:
            return f"{h}h {m:02d}m"
        if m:
            return f"{m}m {sec:02d}s"
        return f"{sec}s"

    def _tick_clock(self) -> None:
        # Refresh the status bar once a second while running so the clock ticks.
        if self._is_running:
            self._update_status()

    def _poll_db(self) -> None:
        """Pull new analyst findings from DB when it changes."""
        if self._activity_store is None:
            return
        try:
            s = self._activity_store
            v = s._conn.execute("PRAGMA data_version").fetchone()[0]
            if v == self._last_db_version:
                return
            self._last_db_version = v
            # Pull activity_log rows newer than last seen
            rows = s._conn.execute(
                "SELECT id, ts, message FROM activity_log"
                " WHERE engagement_id = ? AND id > ? ORDER BY id",
                (s.engagement_id, self._db_poll_last_activity_id),
            ).fetchall()
            log = self.query_one("#activity-log", RichLog)
            for r in rows:
                self._db_poll_last_activity_id = max(self._db_poll_last_activity_id, r["id"])
                msg = r["message"]
                if "OPSEC" not in msg:
                    log.write("")
                log.write(msg)
                self._activity_lines.append(msg)

            # Merge analyst token usage into status bar totals
            totals = s.token_usage_totals()
            if totals["input_tokens"] or totals["output_tokens"]:
                self._analyst_tokens = totals
                self._update_status()

            # Sync hosts from DB into the Hosts table
            if self._is_ops_persona:
                for h in s.load_hosts():
                    ports = h.get("open_ports") or []
                    for p in ports:
                        self._add_host_compact(h["ip"], hostname=h.get("hostname", ""),
                                               os_str=h.get("os", ""), port=str(p))
                    if not ports:
                        self._add_host_compact(h["ip"], hostname=h.get("hostname", ""),
                                               os_str=h.get("os", ""))

            # Sync credentials from DB
            if self._is_ops_persona:
                for ident in s.load_identities():
                    self._show_cred_in_table(ident.model_dump(), source="analyst")

            # Sync findings from DB
            for f in s.load_findings():
                self._add_finding(f.model_dump())

            # Sync leads from DB into Suggested Commands pane
            self._open_leads = s.load_leads()
            self._refresh_next_steps()
        except Exception as exc:
            logging.getLogger(__name__).warning("DB poll sync failed: %s", exc)

        self._poll_analyst_status()

    def _poll_analyst_status(self) -> None:
        """Read .analyst_status file and update the activity log pane header."""
        from core.paths import OPS_DIR
        base_title = "● ACTIVITY LOG  [dim](Ctrl+L view · Ctrl+Y copy)[/dim]"
        try:
            if self._active_op:
                status_path = OPS_DIR / self._active_op / ".analyst_status"
                if status_path.exists():
                    status = status_path.read_text().strip()
                    if status:
                        title = f"● ACTIVITY LOG [bold yellow]★ {status}[/bold yellow]  [dim](Ctrl+L view · Ctrl+Y copy)[/dim]"
                        self._set_activity_title(title)
                        return
            self._set_activity_title(base_title)
        except Exception:
            self._set_activity_title(base_title)

    def _set_activity_title(self, title: str) -> None:
        """Update the activity log pane header text, avoiding redundant updates."""
        try:
            headers = self.query(".pane-header")
            for h in headers:
                if "ACTIVITY LOG" in str(h.renderable):
                    if str(h.renderable) != title:
                        h.update(title)
                    break
        except Exception:
            pass

    def _set_running(self, value: bool) -> None:
        import time
        if value and self._run_start is None:
            self._run_start = time.monotonic()
        elif not value and self._run_start is not None:
            self._run_accum += time.monotonic() - self._run_start
            self._run_start = None
        self._is_running = value
        inp = self.query_one("#cmd-input", CmdInput)
        inp.placeholder = (
            "⚡ send instruction to agent  (/ still works)" if value
            else "PDTMJ-AI ›  (/ for commands)"
        )
        self._update_status()

    def _welcome(self) -> None:
        act = self.query_one("#activity-log", RichLog)
        act.write("[bold cyan]PDTMJ-AI[/bold cyan]")
        act.write("")
        act.write("[dim]  /         list all commands[/dim]")
        act.write("[dim]  /config   view or change settings[/dim]")
        act.write("[dim]  /info     current config snapshot[/dim]")
        act.write("")

    def _show_help(self) -> None:
        from ui.commands import handle_help
        lines, _ = handle_help()
        self._show_cmd_output(lines, True)

    @staticmethod
    def _assessment_files() -> list:
        """All assessment.json files, newest first — the new per-assessment folders
        (assessments/*/assessment.json) plus any legacy results/assessment_*.json."""
        files = list(ASSESSMENTS_DIR.glob("*/assessment.json"))
        files += [f for f in RESULTS_DIR.glob("assessment_*.json")
                  if not f.name.endswith(".state.json")]
        return sorted(files, key=lambda f: f.stat().st_mtime, reverse=True)

    @staticmethod
    def _fmt_date(d: dict, f) -> str:
        """Local 'YYYY-MM-DD HH:MM' from the record's start_time, else file mtime."""
        from datetime import datetime
        raw = d.get("start_time")
        try:
            if raw:
                return datetime.fromisoformat(raw).astimezone().strftime("%Y-%m-%d %H:%M")
        except Exception:
            pass
        return datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M")

    def _list_runs(self) -> None:
        assessment_files = self._assessment_files()
        single_files = sorted(
            [f for f in RESULTS_DIR.glob("*.json")
             if not f.name.startswith("assessment_") and not f.name.startswith("pipeline_")],
            key=lambda f: f.stat().st_mtime, reverse=True,
        )
        if not assessment_files and not single_files:
            self._activity("[dim]No runs found.[/dim]")
            return
        lines = []
        if assessment_files:
            lines.append("Assessments:")
            lines.append("")
            for f in assessment_files[:15]:
                try:
                    d = json.loads(f.read_text(encoding="utf-8"))
                    aid     = d.get("id", "?")
                    target  = d.get("target", "?")
                    status  = d.get("status", "?")
                    if status == "running":
                        pid_file = f.parent / "running.pid"
                        if pid_file.exists():
                            try:
                                pid = int(pid_file.read_text(encoding="utf-8").strip())
                                os.kill(pid, 0)   # raises if process is dead
                            except (OSError, ProcessLookupError, ValueError):
                                status = "interrupted"
                        else:
                            status = "interrupted"
                    runs    = d.get("runs", [])
                    agents  = ", ".join(r.get("agent", "?") for r in runs)
                    n       = sum(len(r.get("findings", [])) for r in runs)
                    cost    = sum(r.get("estimated_cost_usd", 0) for r in runs)
                    date    = self._fmt_date(d, f)
                    sc      = "green" if status == "complete" else ("yellow" if status == "running" else "red")
                    lines.append(
                        f"  [dim]{date}[/dim]  [cyan]{aid}[/cyan]  [dim]{target}[/dim]"
                        f"  [{sc}]{status}[/{sc}]  {len(runs)} agent(s)  {n} finding(s)"
                        + (f"  [dim]${cost:.4f}[/dim]" if cost else "")
                    )
                    if agents:
                        lines.append(f"    [dim]{agents}[/dim]")
                except Exception:
                    pass
            lines.append("")
            lines.append("[dim]Load one with: [/dim][cyan]/assessment load <id>[/cyan]")
        if single_files:
            lines.append("")
            lines.append("Single-agent runs:")
            lines.append("")
            for f in single_files[:10]:
                try:
                    d = json.loads(f.read_text(encoding="utf-8"))
                    run_id = d.get("id", "?")
                    agent  = d.get("agent", "?")
                    target = d.get("target", "?")
                    status = d.get("status", "?")
                    n      = len(d.get("findings", []))
                    cost   = d.get("estimated_cost_usd", 0)
                    sc     = "green" if status == "complete" else "red"
                    lines.append(
                        f"  [cyan]{run_id}[/cyan]  {agent}  [dim]{target}[/dim]"
                        f"  [{sc}]{status}[/{sc}]  {n} finding(s)"
                        + (f"  [dim]${cost:.4f}[/dim]" if cost else "")
                    )
                except Exception:
                    pass
        self._show_cmd_output(lines, True)

    def _replay_engagement(self, jsonl_path) -> None:
        """Re-render a saved assessment's activity log from its structured event
        stream, through the live `_handle_event` renderer (with `_replaying` set so it
        renders only — no state mutation). This restores the exact colours and the
        expanded multi-line tool output the live view shows; the flat engagement.log
        can't, since it stores compact JSON with escaped newlines."""
        self._replaying = True
        try:
            for ln in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    ev = json.loads(ln)
                except Exception:
                    continue
                try:
                    self._handle_event(ev)
                except Exception:
                    continue   # one malformed/unknown event must not abort the replay
        finally:
            self._replaying = False

    def _cmd_load(self, assessment_id: str) -> None:
        """Load a saved assessment back into the TUI panels by id (or id prefix)."""
        if self._is_running:
            self._show_cmd_output(["An engagement is running — /pause or /end it first."], False)
            return
        aid = assessment_id.strip()
        # New layout: assessments/<dir>/assessment.json whose folder/record carries
        # the id; legacy: results/assessment_<id>_<target>.json. Match either.
        matches = [m for m in self._assessment_files()
                   if aid in m.parent.name or aid in m.name]
        if not matches:
            self._show_cmd_output(
                [f"No assessment found for id '{aid}'.",
                 "Run [cyan]/assessment list[/cyan] to see saved assessments."], False)
            return
        path = sorted(matches, key=lambda m: m.stat().st_mtime, reverse=True)[0]
        try:
            assessment = Assessment(**json.loads(path.read_text(encoding="utf-8")))
        except Exception as e:
            self._show_cmd_output([f"Failed to load {path.name}: {e}"], False)
            return

        # Clean board and wipe the live log — we repopulate it from the saved log.
        self._reset_assessment_view(clear_log=True)
        self._current_assessment      = assessment
        self._current_assessment_path = path
        self._current_assessment_dir  = path.parent if path.parent != RESULTS_DIR else None

        # Logs window ← rebuild it from the saved structured event stream
        # (engagement.jsonl), replayed through the SAME renderer the live view uses,
        # so colours and multi-line output come back exactly as they ran. The plain
        # engagement.log is only a fallback for assessments saved before the jsonl
        # existed (it's compact JSON, so its tool output shows literal "\n").
        jsonl_path = path.parent / "engagement.jsonl"
        if jsonl_path.exists():
            self._replay_engagement(jsonl_path)
        else:
            log_path = path.parent / "engagement.log"
            if not log_path.exists():
                log_path = LOGS_DIR / f"{path.stem}.log"
            if log_path.exists():
                try:
                    act = self.query_one("#activity-log", RichLog)
                    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        self._activity_lines.append(line)
                        act.write(line)
                except Exception:
                    pass

        # Findings ← every run's findings.
        n_find = 0
        for run in assessment.runs:
            for f in run.findings:
                self._add_finding(f.model_dump())
                n_find += 1

        # Hosts / Creds / Flags ← the masked state snapshot, if it exists.
        n_host = n_cred = n_flag = 0
        snap_path = path.with_suffix(".state.json")
        if snap_path.exists():
            try:
                snap = json.loads(snap_path.read_text(encoding="utf-8"))
            except Exception:
                snap = {}
            recon = snap.get("recon", {}) or {}
            for ip, os_str in (recon.get("os_info", {}) or {}).items():
                self._host_os[ip] = os_str; self._agent_os_ips.add(ip)
            for ip, name in (recon.get("host_names", {}) or {}).items():
                self._host_name.setdefault(ip, name)
            for s in snap.get("services", []):
                host = s.get("host", "")
                if s.get("os"):
                    self._host_os[host] = s["os"]; self._agent_os_ips.add(host)
                fp = f"{s.get('app','')} {s.get('version','')}".strip() if s.get("app") \
                    else (s.get("version", "") or "")
                if s.get("port"):
                    self._add_host_row(host, {
                        "port": s.get("port"), "protocol": "tcp",
                        "service": s.get("service", ""), "version": fp,
                        "tech": s.get("tech", ""), "hostname": self._host_name.get(host, ""),
                        "vhost": s.get("vhost", ""), "bind": s.get("bind", ""),
                    }, authoritative=True)
                    n_host += 1
            for c in snap.get("credentials", []):
                self._show_cred_in_table({
                    "cred_type":     c.get("cred_type"),
                    "username":      c.get("username"),
                    "secret":        c.get("secret_masked", ""),   # masked-only, never cleartext
                    "secret_format": c.get("secret_format", ""),
                    "location":      c.get("location") or c.get("service", ""),
                    "used_at":       c.get("used_at", []),
                    "verified":      c.get("verified"),
                }, source="loaded")
                n_cred += 1
            for fl in snap.get("flags", []):
                self._add_flag_row(fl.get("value", ""), fl.get("location", ""),
                                   bool(fl.get("verified")))
                n_flag += 1
            self._sync_flags_tab()

        note = "" if snap_path.exists() else "  [yellow](no saved panel snapshot — findings only)[/yellow]"
        self._show_cmd_output(
            [f"Loaded assessment {assessment.id}  ({assessment.target}, {assessment.status})",
             f"  {n_find} finding(s) · {n_host} host(s) · {n_cred} cred(s) · {n_flag} flag(s){note}",
             "  /report to regenerate the HTML report for this assessment."], True)

    def _finalize_halted_engagement(self) -> None:
        """/end from a halted engagement (quota/pause/cap): mark it ended, run the
        teardown a resumable halt had deferred, and render the report from the work
        completed — no resume or LLM needed, so it works even when the quota is spent."""
        with self._pipeline_lock:
            resume = self._pipeline_resume
            self._pipeline_resume = None
        self._activity("[bold green]■ Engagement ended (/end) — finalizing the report "
                       "from work completed.[/bold green]")
        self._teardown_global()                       # terminal end → run the deferred teardown
        assessment = self._current_assessment
        if assessment:
            assessment.status = "interrupted"
            try:
                assessment.end_time = now_utc()
                if self._current_assessment_path:
                    self._current_assessment_path.write_text(
                        assessment.model_dump_json(indent=2), encoding="utf-8")
            except Exception:
                pass
        from core.config import get as _cfg_get
        if _cfg_get("reporting", True):
            self._cmd_report()
        else:
            self._show_cmd_output(
                ["Engagement ended. Reporting is OFF — run /report to make one on demand."], True)

    def _report_extra_kwargs(self) -> dict:
        """Compute the extra kwargs for generate_merged_report from live state."""
        persona = self._active_persona or ""
        hosts = []
        if self._current_state is not None and self._current_state.recon:
            hosts = [h for h in self._current_state.recon.open_ports if h.get("port")]
        show_usage = persona == "pentest-ctf"
        if persona in ("pentest", "redteam"):
            from core.config import get as _cfg
            show_usage = bool(_cfg("exploitation", False)) and not bool(_cfg("confirm_exploit", True))
        op_name = ""
        iocs: list = []
        if persona in ("pentest", "redteam"):
            try:
                from core.paths import OPS_DIR
                active_op_file = OPS_DIR / ".active_op"
                if active_op_file.exists():
                    op_name = active_op_file.read_text(encoding="utf-8").strip()
                if op_name:
                    from core.engagement_store import EngagementStore
                    store, _, _ = EngagementStore.open_or_create(op_name)
                    iocs = store.load_iocs()
            except Exception:
                pass
        return dict(persona=persona, hosts=hosts, show_usage=show_usage,
                    op_name=op_name, iocs=iocs)

    def _cmd_report(self) -> None:
        """Handle /report — generate HTML from last assessment, or most recent runs."""
        from reporting.formatter import generate_merged_report
        self._show_cmd_output(["Generating HTML report…"], True)
        extra = self._report_extra_kwargs()
        if self._current_assessment and self._current_assessment.runs:
            try:
                path = generate_merged_report(
                    self._current_assessment.runs,
                    self._current_assessment_dir or RESULTS_DIR,
                    fmt="html", target=self._current_assessment.target,
                    **extra,
                )
                self._show_cmd_output([f"Report saved: {path}"], True)
                self._activity(f"[green]HTML Report:[/green] {path}")
            except Exception as e:
                self._show_cmd_output([f"Report failed: {e}"], False)
        else:
            # Fallback: load most recent assessment JSON from disk
            assessment_files = sorted(
                RESULTS_DIR.glob("assessment_*.json"),
                key=lambda f: f.stat().st_mtime, reverse=True,
            )
            if not assessment_files:
                # Last resort: single-agent run files for same target
                files = sorted(
                    [f for f in RESULTS_DIR.glob("*.json") if not f.name.startswith("assessment_")],
                    key=lambda f: f.stat().st_mtime, reverse=True,
                )
                if not files:
                    self._show_cmd_output(["No runs found. Run an assessment first."], False)
                    return
                from core.models import EngagementRun
                try:
                    first_target = json.loads(files[0].read_text(encoding="utf-8")).get("target", "")
                    runs = []
                    for f in files:
                        d = json.loads(f.read_text(encoding="utf-8"))
                        if d.get("target") == first_target:
                            runs.append(EngagementRun(**d))
                    runs.sort(key=lambda r: r.start_time)
                    path = generate_merged_report(runs, files[0].parent, fmt="html",
                                                  target=first_target, **extra)
                    self._show_cmd_output([f"Report saved: {path}"], True)
                    self._activity(f"[green]HTML Report:[/green] {path}")
                except Exception as e:
                    self._show_cmd_output([f"Report failed: {e}"], False)
                return
            try:
                d = json.loads(assessment_files[0].read_text(encoding="utf-8"))
                assessment = Assessment(**d)
                path = generate_merged_report(
                    assessment.runs, assessment_files[0].parent,
                    fmt="html", target=assessment.target,
                    **extra,
                )
                self._show_cmd_output([f"Report saved: {path}"], True)
                self._activity(f"[green]HTML Report:[/green] {path}")
            except Exception as e:
                self._show_cmd_output([f"Report failed: {e}"], False)

    def _make_report(self, run_id: str) -> None:
        from core.models import EngagementRun
        from reporting.formatter import generate_report
        safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", run_id)
        matches = list(RESULTS_DIR.glob(f"{safe_id}*.json"))
        if not matches:
            self._activity(f"[red]No run found matching: {run_id}[/red]")
            return
        try:
            data = json.loads(matches[0].read_text(encoding="utf-8"))
            run  = EngagementRun(**data)
            path = generate_report(run, matches[0].parent)
            self._activity(f"[green]Report:[/green] {path}")
        except Exception as e:
            self._activity(f"[red]Report failed: {e}[/red]")

    # ── Findings pane ─────────────────────────────────────────────────────────

    def _reset_assessment_view(self, clear_log: bool = False, full: bool = False) -> None:
        """Clear the in-memory TUI panels (Hosts / Findings / Creds / Flags and
        their tracking) so a new or loaded assessment starts on a clean board.
        Touches only UI state — never deletes saved results or on-disk session
        logs. Operator `/cred` entries are kept (they seed the next run) and
        re-rendered. By default the activity/Logs scrollback is preserved (a
        separator is written); pass clear_log=True to wipe it (used by /load,
        which then repopulates it from the loaded assessment's log).

        Pass full=True for a blank-slate reset (used by /clear): also wipes the
        activity log, the token/cost meter, the agent/target breadcrumb, and the
        operator's manual credentials — i.e. the window as if just opened. Only
        the command I/O area is left untouched."""
        self.query_one("#hosts-table", DataTable).clear()
        self._host_rows.clear(); self._host_rowkeys.clear()
        self._host_os.clear(); self._host_name.clear()
        self._agent_cols.clear(); self._agent_os_ips.clear()
        self._host_rowdata.clear()
        self._hosts_compact.clear()
        self._open_leads.clear()

        self.query_one("#findings-list", ListView).clear()
        self._findings.clear(); self._findings_title_map.clear()

        if full:
            self._manual_creds.clear()                     # blank slate → drop operator creds too
        self.query_one("#creds-table", DataTable).clear()
        self._cred_reveal.clear()
        for c in self._manual_creds:                       # operator creds persist (none if full)
            self._show_cred_in_table(c, source="manual")

        try:
            self.query_one("#flags-table", DataTable).clear()
        except Exception:
            pass

        self._current_assessment      = None
        self._current_assessment_path = None
        self._current_state           = None
        self._run_accum               = 0.0   # fresh assessment → clock from zero
        self._run_start               = None

        if full:
            self._total_tokens = {"input": 0, "output": 0, "cache_read": 0}
            self._total_cost   = 0.0
            self._current_agent  = ""
            self._current_target = ""

        if clear_log or full:
            self.query_one("#activity-log", RichLog).clear()
            self._activity_lines.clear()
            self._pane_at_blank = True
        else:
            self._activity("[dim]── board cleared ──[/dim]")

        if full:
            self._update_status()   # repaint the bar as idle with a zeroed meter

    def _add_finding(self, f: dict) -> None:
        key = f.get("title", "").lower()
        if key in self._findings_title_map:
            self._findings_title_map[key].update({k: v for k, v in f.items() if v})
        else:
            self._findings.append(f)
            self._findings_title_map[key] = f
        # Re-sort on update too — an update can raise a finding's severity
        self._findings.sort(
            key=lambda x: _SEV_ORDER.get(x.get("severity", "info"), 0),
            reverse=True,
        )
        self._refresh_findings_list()

    def _refresh_findings_list(self) -> None:
        lv = self.query_one("#findings-list", ListView)
        lv.clear()
        for f in self._findings:
            sev = f.get("severity", "info")
            if sev == "info":
                continue  # INFO entries live in the host tabs, not the findings list
            col   = _SEV_COLOR.get(sev, "white")
            mark  = "✓" if f.get("verified") else "◈"
            label = Label(
                f"[{col}]{mark} {sev[:4].upper()}[/{col}] {f.get('title', '')}"
            )
            lv.append(ListItem(label))

    # ── Creds table ───────────────────────────────────────────────────────────

    def _show_cred_in_table(self, c: dict, source: str = "agent") -> None:
        """Add or update a credential row: Type | Username | Secret | Format | Location | ✓."""
        dt        = self.query_one("#creds-table", DataTable)
        secret_type = c.get("secret_type") or c.get("cred_type") or "password"
        username  = c.get("username") or c.get("user") or ""
        secret    = c.get("secret") or c.get("password") or ""
        secret_hash = c.get("secret_hash", "") or ""
        fmt       = c.get("secret_format", "") or ""
        locations = c.get("locations") or []
        location_base = locations[0] if locations else (c.get("location") or c.get("service") or "")
        location = location_base
        if len(locations) > 1:
            location = (location_base + "  ·works@ " + ", ".join(locations[1:])).strip(" ·")
        realm = c.get("realm", "") or ""
        verified  = "✓" if c.get("verified") else ""
        # For hash identities with a cracked cleartext, show the cleartext (masked)
        display_secret = secret if secret else secret_hash
        masked = mask_secret(display_secret)
        if secret and secret_hash:
            masked = f"🔓 {masked}"

        row_key = f"{secret_type}|{username}|{realm}|{location_base}|{(secret or secret_hash)[:8]}"
        self._cred_reveal[row_key] = display_secret

        if dt.row_count > 0 and row_key in [str(k.value) for k in dt.rows]:
            rk = next(k for k in dt.rows if str(k.value) == row_key)
            dt.update_cell(rk, "Secret",   masked,   update_width=True)
            dt.update_cell(rk, "Format",   fmt,      update_width=True)
            dt.update_cell(rk, "Location", location, update_width=True)
            dt.update_cell(rk, "✓",        verified, update_width=True)
        else:
            dt.add_row(secret_type, username, masked, fmt, location, verified, key=row_key)
        if self._active_persona != "pentest-ctf":
            self._add_identity(c)

    def _refresh_creds_table(self) -> None:
        """Rebuild the Creds tab from the authoritative source — live engagement
        state when a run exists (operator + agent creds), else the operator pre-load
        list. Called after a /cred remove or /cred clear."""
        dt = self.query_one("#creds-table", DataTable)
        dt.clear()
        self._cred_reveal.clear()
        if self._current_state is not None and self._current_state.identities:
            for c in self._current_state.identities:
                self._show_cred_in_table(c.model_dump(), source="agent")
        else:
            for c in self._manual_creds:
                self._show_cred_in_table(c, source="manual")
        self._refresh_identities_table()

    # ── Identities table (pipeline layout) ─────────────────────────────────────

    def _add_identity(self, c: dict) -> None:
        """Track an identity in the Identities tab. Shows per-service cap of rows;
        the rest are accessible via /identity <service> list."""
        try:
            dt = self.query_one("#identities-table", DataTable)
        except Exception:
            return
        username = c.get("username") or c.get("user") or ""
        if not username:
            return
        service  = (c.get("service") or "unknown").lower()
        realm    = c.get("realm", "") or ""
        locations = c.get("locations") or []
        loc = locations[0] if locations else (c.get("location") or "")
        if " " in loc and loc.lower().startswith(service):
            host = loc.split(None, 1)[1]
        elif " " in loc:
            host = loc.rsplit(None, 1)[-1]
        else:
            host = realm or loc
        verified = c.get("verified", False)
        secret   = c.get("secret") or c.get("password") or ""
        secret_hash = c.get("secret_hash", "") or ""
        fmt      = (c.get("secret_format") or "").lower()
        ctype    = (c.get("secret_type") or c.get("cred_type") or "password").lower()

        # Access level: cleartext/passable hash > non-cracked hash/ticket > identified-only
        if secret and ctype in ("password", "api_key", "token"):
            access = "✓ cleartext"
        elif secret and secret_hash:
            access = "🔓 cracked"
        elif fmt in ("ntlm", "netlm", "rc4", "aes256") and (secret or secret_hash):
            access = "✓ passable hash"
        elif secret_hash or (ctype == "hash" and secret):
            access = "hash/ticket"
        elif secret:
            access = "✓ cleartext"
        else:
            access = "identified"

        row_key = f"id|{username}|{service}|{host}"
        svc_rows = self._identity_rows.setdefault(service, [])

        if row_key in svc_rows:
            # Update existing row
            rk = next((k for k in dt.rows if str(k.value) == row_key), None)
            if rk:
                dt.update_cell(rk, "Access", access, update_width=True)
            return

        self._identity_total += 1
        svc_rows.append(row_key)

        if len(svc_rows) <= _IDENTITY_PER_SERVICE:
            source = c.get("source_agent") or ""
            dt.add_row(username, service, host, access, source, key=row_key)

        self._sync_identity_tab_label()

    def _sync_identity_tab_label(self) -> None:
        """Update the Identities tab title with total count."""
        try:
            tabs = self.query_one("#info-tabs", TabbedContent)
            tab = tabs.get_tab("tab-identities")
            overflow = self._identity_total - sum(
                min(len(rows), _IDENTITY_PER_SERVICE)
                for rows in self._identity_rows.values()
            )
            if overflow > 0:
                tab.label = f"Identities ({self._identity_total}; +{overflow} hidden)"
            elif self._identity_total:
                tab.label = f"Identities ({self._identity_total})"
        except Exception:
            pass

    def _refresh_identities_table(self) -> None:
        """Rebuild the Identities tab from the engagement state — single source (identities)."""
        try:
            dt = self.query_one("#identities-table", DataTable)
        except Exception:
            return
        dt.clear()
        self._identity_rows.clear()
        self._identity_total = 0
        if self._current_state is not None:
            for ident in self._current_state.identities:
                self._add_identity(ident.model_dump())

    def _identity_list_for_service(self, service: str) -> list[str]:
        """Full identity list for a specific service (for /identity command)."""
        lines = []
        svc = service.lower()
        idents = []
        if self._current_state is not None:
            idents = [i for i in self._current_state.identities
                      if (i.service or "").lower() == svc]
        if not idents:
            return [f"No identities found for service '{service}'."]
        lines.append(f"Identities for [bold]{service}[/bold] ({len(idents)} total):")
        lines.append("")
        for i, ident in enumerate(idents, 1):
            user = ident.username or "(unknown)"
            fmt = (ident.secret_format or "").lower()
            if ident.secret and ident.secret_hash:
                access = "🔓 cracked"
            elif ident.secret and ident.secret_type in ("password", "api_key", "token", ""):
                access = "✓ cleartext"
            elif fmt in ("ntlm", "netlm", "rc4", "aes256") and ident.secret_hash:
                access = "✓ passable hash"
            elif ident.secret_hash:
                access = "hash/ticket"
            else:
                access = "identified"
            loc = ", ".join(ident.locations) if ident.locations else ""
            realm = f"[{ident.realm}]" if ident.realm else ""
            lines.append(f"  {i:3d}. {user:<24s}  {realm:<16s}  {access:<18s}  {loc}")
        return lines

    def _cred_list_lines(self) -> list:
        """Numbered list of every credential on the board so the operator can pull
        one by number. Uses the live engagement state when present (this is where
        agent-discovered creds live), else the operator pre-load list."""
        from core.utils import mask_secret
        if self._current_state is not None and self._current_state.identities:
            lines = [f"  {'#':<3}{'Type':<9}{'Username':<18}{'Secret':<18}{'Location':<18}✓", ""]
            for i, c in enumerate(self._current_state.identities, 1):
                display = c.secret or c.secret_hash or ""
                loc = ", ".join(c.locations) if c.locations else (c.service or "")
                lines.append(
                    f"  {i:<3}{(c.secret_type or 'identity'):<9}{(c.username or ''):<18}"
                    f"{mask_secret(display):<18}{loc:<18}"
                    f"{'✓' if c.verified else ''}")
            lines += ["", "Remove any one (incl. agent-found) with: /cred remove <#>"]
            return lines
        if not self._manual_creds:
            return ["No credentials.  /cred add <user> <pass> [service], or run an engagement."]
        lines = [f"  {'#':<3}{'Type':<9}{'Username':<18}{'Secret':<18}Service", ""]
        for i, c in enumerate(self._manual_creds, 1):
            lines.append(f"  {i:<3}{(c.get('cred_type') or 'password'):<9}"
                         f"{(c.get('username') or ''):<18}"
                         f"{mask_secret(c.get('secret', '')):<18}{c.get('service', '')}")
        lines += ["", "Remove one with: /cred remove <#>"]
        return lines

    def _cred_remove(self, args: list) -> None:
        from core.utils import mask_secret
        if not args:
            self._show_cmd_output(["Usage: /cred remove <#>   (number from /cred list)"], False)
            return
        try:
            n = int(args[0])
        except (ValueError, TypeError):
            self._show_cmd_output([f"'{args[0]}' is not a number. Usage: /cred remove <#>"], False)
            return

        # Live engagement state is authoritative when present — this is what removes
        # an agent-discovered cred so it stops showing up in the agent's context.
        if self._current_state is not None and self._current_state.identities:
            removed = self._current_state.remove_identity(n - 1)
            if removed is None:
                self._show_cmd_output([f"No credential #{n}. Use /cred list."], False)
                return
            # Drop a matching operator pre-load entry too, so a later reset won't re-seed it.
            match_secret = removed.secret or removed.secret_hash
            self._manual_creds = [m for m in self._manual_creds
                                  if not (m.get("secret") == match_secret
                                          and (m.get("username") or None) == removed.username)]
            self._refresh_creds_table()
            who = f"{removed.username}:" if removed.username else ""
            loc = ", ".join(removed.locations) if removed.locations else (removed.service or removed.secret_type or "")
            self._show_cmd_output(
                [f"Removed #{n}  {who}{mask_secret(match_secret)}  ({loc}).",
                 "The agent will no longer see it in its context."], True)
            return

        # No live state → operate on the operator pre-load list.
        if 1 <= n <= len(self._manual_creds):
            removed = self._manual_creds.pop(n - 1)
            self._refresh_creds_table()
            self._show_cmd_output(
                [f"Removed #{n}  {removed.get('username', '')}:"
                 f"{mask_secret(removed.get('secret', ''))}."], True)
        else:
            self._show_cmd_output([f"No credential #{n}. Use /cred list."], False)

    # ── Flags table (CTF) ───────────────────────────────────────────────────────

    def _sync_flags_tab(self) -> None:
        """Show the Flags tab only when the CTF persona is active."""
        try:
            tabs = self.query_one("#info-tabs", TabbedContent)
            if self._active_persona == "pentest-ctf":
                tabs.show_tab("tab-flags")
            else:
                tabs.hide_tab("tab-flags")
        except Exception:
            pass

    def _clear_display_state(self) -> None:
        """Reset panel data so stale items from a previous persona don't carry over."""
        self._host_rows.clear(); self._host_rowkeys.clear()
        self._host_os.clear(); self._host_name.clear()
        self._agent_cols.clear(); self._agent_os_ips.clear()
        self._host_rowdata.clear(); self._hosts_compact.clear()
        self._open_leads.clear()
        self._identity_rows.clear(); self._identity_total = 0
        self._findings.clear(); self._findings_title_map.clear()
        try:
            self.query_one("#findings-list", ListView).clear()
        except Exception:
            pass
        self._cmd_list.clear()
        try:
            self.query_one("#next-steps-content", ListView).clear()
        except Exception:
            pass

    @work(exclusive=True)
    async def _rebuild_left_pane(self) -> None:
        """Rebuild the left pane layout when persona switches between ops and ctf."""
        try:
            lp = self.query_one("#left-pane", Vertical)
        except Exception:
            return

        await lp.remove_children()
        self._clear_display_state()

        if self._is_ops_persona and not self._use_pipeline_layout:
            info_tabs = TabbedContent(id="info-tabs")
            next_steps = Vertical(id="next-steps-container")
            await lp.mount(info_tabs, next_steps)
            await info_tabs.add_pane(TabPane("Beacons",     DataTable(id="beacons-table",     cursor_type="row"), id="tab-beacons"))
            await info_tabs.add_pane(TabPane("Hosts",       DataTable(id="hosts-table",       cursor_type="row"), id="tab-hosts"))
            await info_tabs.add_pane(TabPane("Creds",       DataTable(id="creds-table",       cursor_type="row"), id="tab-creds"))
            await info_tabs.add_pane(TabPane("Identities",  DataTable(id="identities-table",  cursor_type="row"), id="tab-identities"))
            await info_tabs.add_pane(TabPane("Findings",    ListView(id="findings-list"),                         id="tab-findings"))
            await next_steps.mount(
                Static("● SUGGESTED COMMANDS", classes="pane-header", id="next-steps-label"),
                ListView(id="next-steps-content"),
            )
        else:
            info_tabs = TabbedContent(id="info-tabs")
            await lp.mount(
                Static("● FINDINGS", classes="pane-header"),
                ListView(id="findings-list"),
                info_tabs,
            )
            await info_tabs.add_pane(TabPane("Hosts",  DataTable(id="hosts-table",  cursor_type="row"), id="tab-hosts"))
            await info_tabs.add_pane(TabPane("Creds",  DataTable(id="creds-table",  cursor_type="row"), id="tab-creds"))
            await info_tabs.add_pane(TabPane("Identities", DataTable(id="identities-table", cursor_type="row"), id="tab-identities"))
            await info_tabs.add_pane(TabPane("Flags",  DataTable(id="flags-table",  cursor_type="row"), id="tab-flags"))

        self._setup_table_columns_after_rebuild()

    def _setup_table_columns_after_rebuild(self) -> None:
        """Re-add column headers after a left-pane rebuild."""
        try:
            ct = self.query_one("#creds-table", DataTable)
            for label in ("Type", "Username", "Secret", "Format", "Location", "✓"):
                ct.add_column(label, key=label)
        except Exception:
            pass
        try:
            ht = self.query_one("#hosts-table", DataTable)
            if self._is_ops_persona:
                for label in ("IP", "Hostname", "OS", "Ports"):
                    ht.add_column(label, key=label)
                bt = self.query_one("#beacons-table", DataTable)
                for label in ("ID", "From", "OS", "Connected"):
                    bt.add_column(label, key=label)
            else:
                for label in ("IP", "Hostname", "Vhost", "OS", "Port", "Protocol", "Service", "Fingerprint", "Tech"):
                    ht.add_column(label, key=label)
        except Exception:
            pass
        try:
            it = self.query_one("#identities-table", DataTable)
            for label in ("Username", "Service", "Host", "Access", "Source"):
                it.add_column(label, key=label)
        except Exception:
            pass
        try:
            ft = self.query_one("#flags-table", DataTable)
            for label in ("Flag", "Where", "✓"):
                ft.add_column(label, key=label)
        except Exception:
            pass
        self._sync_flags_tab()

    def _add_flag_row(self, value: str, location: str, verified: bool) -> None:
        dt = self.query_one("#flags-table", DataTable)
        row_key = value
        if dt.row_count > 0 and row_key in [str(k.value) for k in dt.rows]:
            rk = next(k for k in dt.rows if str(k.value) == row_key)
            dt.update_cell(rk, "Where", location, update_width=True)
            dt.update_cell(rk, "✓", "✓" if verified else "", update_width=True)
            return
        dt.add_row(value, location, "✓" if verified else "", key=row_key)

    # ── Hosts table (static) ────────────────────────────────────────────────────

    def _add_host_row(self, ip: str, port_entry: dict, authoritative: bool = False) -> None:
        """Add or update one row in the single target tracker.

        One row per host:port. Columns: IP | Hostname | OS | Port | Protocol |
        Service | Fingerprint | Tech. `authoritative` distinguishes the agent's own
        interpretation (record_service — wins, and locks the cell) from the raw
        nmap baseline (only fills blanks, never clobbers an agent-set cell). This
        stops the scan baseline re-posting every cycle from reverting the LLM's
        "Camaleon CMS" back to "nginx 1.26.3".
        """
        dt       = self.query_one("#hosts-table", DataTable)
        port     = str(port_entry.get("port", ""))
        proto    = port_entry.get("protocol", "tcp")
        proto_disp = (proto or "tcp").upper()      # TCP / UDP column
        service  = port_entry.get("service", "") or ""
        fingerprint = port_entry.get("version", "") or port_entry.get("product", "") or ""
        tech     = port_entry.get("tech", "") or ""
        vhost    = port_entry.get("vhost", "") or ""
        bind     = port_entry.get("bind", "") or ""
        # A loopback service shows its bind in the Port cell (127.0.0.1:8080) — reachable
        # only via a pivot — instead of masquerading as an externally-open port.
        bind_addr = "127.0.0.1" if bind == "loopback" else bind
        port_disp = f"{bind_addr}:{port}" if bind_addr else port
        if port_entry.get("hostname"):
            self._host_name.setdefault(ip, port_entry["hostname"])
        hostname = self._host_name.get(ip, "")
        os_str   = self._host_os.get(ip, "")
        grp_prefix = f"{ip}:{port}/{proto}:"       # the ip:port group; vhost follows
        row_key    = f"{grp_prefix}{vhost}"

        # #4: a real vhost row hides the bare baseline; a baseline is dropped once
        # vhosts own the ip:port.
        if vhost:
            self._remove_host_row(grp_prefix)
        elif any(k != grp_prefix and k.startswith(grp_prefix) for k in self._host_rows):
            return

        # _host_rowdata is the complete source of truth (for copy + regroup); merge so
        # a partial update never blanks a prior value.
        prev = self._host_rowdata.get(row_key)
        if prev:
            hostname    = hostname or prev[1]
            service     = service or prev[5]
            fingerprint = fingerprint or prev[6]
            tech        = tech or prev[7]
        self._host_rowdata[row_key] = (ip, hostname, vhost, port_disp, proto_disp,
                                       service, fingerprint, tech)
        owned = self._agent_cols.setdefault(row_key, set())

        def _set(rk, col: str, val: str) -> None:
            if not val:
                return
            if authoritative:
                dt.update_cell(rk, col, val, update_width=True)
                owned.add(col)
            elif col not in owned:                  # baseline: don't clobber the agent
                dt.update_cell(rk, col, val, update_width=True)

        if row_key in self._host_rows:
            rk = self._host_rowkeys.get(row_key)
            if rk is None:
                return
            for col, val in (("Service", service), ("Fingerprint", fingerprint),
                             ("Tech", tech), ("Hostname", hostname), ("OS", os_str)):
                _set(rk, col, val)
            self._sort_hosts(dt)
            return

        self._host_rows.add(row_key)
        self._host_rowkeys[row_key] = dt.add_row(
            ip, hostname, vhost, os_str, port_disp, proto_disp, service, fingerprint, tech, key=row_key)
        if authoritative:
            for col, val in (("Service", service), ("Fingerprint", fingerprint),
                             ("Tech", tech), ("Hostname", hostname), ("OS", os_str)):
                if val:
                    owned.add(col)
        self._sort_hosts(dt)

    def _remove_host_row(self, row_key: str) -> None:
        rk = self._host_rowkeys.pop(row_key, None)
        self._host_rows.discard(row_key)
        self._agent_cols.pop(row_key, None)
        self._host_rowdata.pop(row_key, None)
        if rk is not None:
            try:
                self.query_one("#hosts-table", DataTable).remove_row(rk)
            except Exception:
                pass

    @staticmethod
    def _host_sort_key(values: tuple) -> tuple:
        """Order rows by IP (numeric octet order), protocol (UDP before TCP), port,
        then vhost. IPv4 sorts ahead of any non-IPv4 label; the leading group flag
        keeps int- and str-keyed rows from being compared."""
        ip_val, proto_val, port_val, vhost_val = values
        proto_key = 0 if str(proto_val).upper() == "UDP" else 1   # UDP first
        try:
            port_key = int(str(port_val).rpartition(":")[2])       # bare or "127.0.0.1:8080"
        except (ValueError, TypeError):
            port_key = 0
        vhost_key = str(vhost_val or "")
        parts = str(ip_val).split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            return (0, tuple(int(p) for p in parts), proto_key, port_key, vhost_key)
        return (1, str(ip_val), proto_key, port_key, vhost_key)

    def _sort_hosts(self, dt: "DataTable | None" = None) -> None:
        dt = dt or self.query_one("#hosts-table", DataTable)
        # Restore the group-shared cells before sorting — regroup blanks them on
        # follower rows, and the sort must see the real IP/Port/Protocol values.
        for key, data in self._host_rowdata.items():
            rk = self._host_rowkeys.get(key)
            if rk is None:
                continue
            for col, val in (("IP", data[0]), ("Port", data[3]), ("Protocol", data[4])):
                try:
                    dt.update_cell(rk, col, val, update_width=True)
                except Exception:
                    pass
        dt.sort("IP", "Protocol", "Port", "Vhost", key=self._host_sort_key)
        self._regroup_hosts(dt)

    def _regroup_hosts(self, dt: "DataTable | None" = None) -> None:
        """#4 grouped view: within an ip:port:proto group only the first row shows the
        shared IP/Hostname/OS/Port/Protocol; siblings blank them so vhosts read as a
        cluster. _host_rowdata keeps full values for copy."""
        dt = dt or self.query_one("#hosts-table", DataTable)
        try:
            ordered = list(dt.ordered_rows)
        except Exception:
            return
        prev_group = None
        for row in ordered:
            data = self._host_rowdata.get(str(row.key.value))
            if not data:
                continue
            ip, hostname, _vhost, port, proto_disp = data[0], data[1], data[2], data[3], data[4]
            group  = (ip, port, proto_disp)
            leader = group != prev_group
            prev_group = group
            for col, val in (("IP", ip), ("Hostname", hostname), ("OS", self._host_os.get(ip, "")),
                             ("Port", port), ("Protocol", proto_disp)):
                try:
                    dt.update_cell(row.key, col, val if leader else "", update_width=True)
                except Exception:
                    pass

    def _update_host_field(self, ip: str, column: str, value: str) -> None:
        """Backfill a host-level column (OS/Hostname) across every row for an IP."""
        if not value:
            return
        dt = self.query_one("#hosts-table", DataTable)
        prefix = f"{ip}:"
        if column == "Hostname":                    # keep rowdata (copy source) current
            for k, d in self._host_rowdata.items():
                if k.startswith(prefix):
                    self._host_rowdata[k] = (d[0], value) + d[2:]
        self._regroup_hosts(dt)                     # leader gets it, siblings stay blank

    # ── Compact hosts (ops persona) ───────────────────────────────────────────

    def _add_host_compact(self, ip: str, hostname: str = "", os_str: str = "", port: str = "") -> None:
        """Ops persona: one row per host, aggregate ports into a single Ports cell."""
        if not ip:
            return
        h = self._hosts_compact.setdefault(ip, {"hostname": "", "os": "", "ports": []})
        if hostname:
            h["hostname"] = hostname
        if os_str:
            h["os"] = os_str
        if port and port not in h["ports"]:
            h["ports"].append(port)
        dt = self.query_one("#hosts-table", DataTable)
        ports_str = ", ".join(h["ports"][:10]) + ("…" if len(h["ports"]) > 10 else "")
        try:
            dt.update_cell(ip, "Hostname", h["hostname"], update_width=True)
            dt.update_cell(ip, "OS", h["os"], update_width=True)
            dt.update_cell(ip, "Ports", ports_str, update_width=True)
        except Exception:
            dt.add_row(ip, h["hostname"], h["os"], ports_str, key=ip)

    # ── Suggested Commands (ops persona) ──────────────────────────────────────

    def _refresh_next_steps(self) -> None:
        try:
            ns = self.query_one("#next-steps-content", ListView)
        except Exception:
            return
        _DEAD = {"dead", "exhausted", "skipped", "confirmed", "refuted"}
        _REACH = {"recon": 0, "service": 1, "vuln": 2, "exploited": 3,
                  "foothold": 4, "user": 5, "privesc": 6, "root": 7, "objective": 8}
        _COST_W = {"cheap": 1.0, "medium": 3.0, "expensive": 6.0}
        _RISK_CLR = {"low": "green", "medium": "yellow", "high": "red", "certain": "bold red"}

        leads = [l for l in self._open_leads if l.get("status") not in _DEAD]

        ns.clear()
        self._cmd_list.clear()

        if not leads:
            ns.append(ListItem(Static("[dim]No suggested commands yet[/dim]")))
            return

        def _ev(l: dict) -> float:
            gain = max(1, _REACH.get(l.get("reach_level", "vuln"), 2))
            return gain * float(l.get("prior", 0.5)) / _COST_W.get(l.get("cost", "medium"), 3.0)

        from rich.markup import escape as _esc
        sorted_leads = sorted(leads, key=_ev, reverse=True)

        seen_cmds: set[str] = set()
        for l in sorted_leads:
            cmd = l.get("command", "")
            if not cmd:
                m = __import__("re").search(r"command:(.+?)(?:\n|$)", l.get("notes", ""))
                if m:
                    cmd = m.group(1).strip()
            if not cmd or cmd in seen_cmds:
                continue
            seen_cmds.add(cmd)
            why = l.get("rationale") or l.get("description", "")[:60]
            opsec = l.get("opsec", "medium")
            oc = _RISK_CLR.get(opsec, "yellow")
            lbl = {"low": "LOW", "medium": "MED", "high": "HIGH", "critical": "CRIT"}.get(opsec, "MED")
            markup = f"[{oc}]{lbl:4s}[/{oc}]  [dim]{_esc(why)}[/dim]\n      [bold]{_esc(cmd)}[/bold]"
            ns.append(ListItem(Static(markup, markup=True)))
            self._cmd_list.append(cmd)
            if len(self._cmd_list) >= 8:
                break

    # ── Event handler ─────────────────────────────────────────────────────────

    # ── Message handlers (run on the event loop — safe to await) ─────────────

    def on_pentest_app_activity(self, ev: Activity) -> None:
        self._activity(ev.text)

    def on_pentest_app_running(self, ev: Running) -> None:
        self._set_running(ev.active)

    def on_pentest_app_finding(self, ev: Finding) -> None:
        self._add_finding(ev.finding)

    def on_pentest_app_port(self, ev: Port) -> None:
        if not ev.ip or not ev.entry.get("port"):
            return
        if self._is_ops_persona:
            port_str = str(ev.entry["port"])
            self._add_host_compact(ev.ip, hostname=ev.entry.get("hostname", ""), port=port_str)
        else:
            self._add_host_row(ev.ip, ev.entry)

    def on_pentest_app_os_info(self, ev: OsInfo) -> None:
        # nmap OS guess (baseline) — store and backfill, but never overwrite an OS
        # the agent already set via record_service.
        if not ev.ip or not ev.os_str:
            return
        if self._is_ops_persona:
            self._add_host_compact(ev.ip, os_str=ev.os_str)
        elif ev.ip not in self._agent_os_ips:
            self._host_os[ev.ip] = ev.os_str
            self._update_host_field(ev.ip, "OS", ev.os_str)

    def on_pentest_app_service(self, ev: Service) -> None:
        # Agent-annotated service detail — the LLM's interpretation of the raw
        # scan. AUTHORITATIVE: it wins over the nmap baseline and locks the cells.
        if self._is_ops_persona:
            port_str = str(ev.port) if ev.port else ""
            self._add_host_compact(ev.host, hostname=ev.hostname, os_str=ev.os, port=port_str)
            return
        if ev.os and ev.host:
            self._host_os[ev.host] = ev.os
            self._agent_os_ips.add(ev.host)
            self._update_host_field(ev.host, "OS", ev.os)
        if ev.hostname and ev.host:
            self._host_name[ev.host] = ev.hostname
            self._update_host_field(ev.host, "Hostname", ev.hostname)
        if ev.port:
            fingerprint = (f"{ev.app} {ev.version}".strip()) if ev.app else ""
            self._add_host_row(ev.host, {
                "port": ev.port, "protocol": "tcp", "service": ev.service,
                "version": fingerprint, "tech": ev.tech, "vhost": ev.vhost,
                "bind": ev.bind,
            }, authoritative=True)

    def on_pentest_app_shell(self, ev: Shell) -> None:
        try:
            bt = self.query_one("#beacons-table", DataTable)
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            try:
                bt.update_cell(ev.session_id, "From", ev.addr, update_width=True)
                if ev.os_hint:
                    bt.update_cell(ev.session_id, "OS", ev.os_hint, update_width=True)
            except Exception:
                bt.add_row(ev.session_id, ev.addr, ev.os_hint, ts, key=ev.session_id)
        except Exception:
            pass

    def on_pentest_app_cred(self, ev: Cred) -> None:
        if not ev.secret and not ev.secret_hash:
            return
        self._show_cred_in_table({
            "secret_type":   ev.secret_type,
            "username":      ev.username,
            "secret":        ev.secret,          # real value; table masks for display
            "secret_hash":   ev.secret_hash,
            "secret_format": ev.secret_format,
            "realm":         ev.realm,
            "service":       ev.service,
            "locations":     ev.locations,
            "verified":      ev.verified,
        }, source="agent")

    def on_pentest_app_flag(self, ev: Flag) -> None:
        self._add_flag_row(ev.value, ev.location, ev.verified)

    async def on_pentest_app_pipeline_event(self, ev: PipelineEvent) -> None:
        self._handle_event(ev.ev)

    # ── Pipeline event dispatcher (non-state events only) ─────────────────────

    # Output fields worth showing inline, in priority order (the "most important
    # pieces"); structured-only results fall back to a compact JSON line.
    _SNIPPET_TEXT_KEYS = ("stdout", "output", "text", "body", "raw", "result",
                          "response", "content", "data")
    _SNIPPET_MAX_LINES = 8
    _SNIPPET_MAX_WIDTH = 160

    def _output_snippet(self, output) -> list[str]:
        """A few lines of the ACTUAL tool output for the activity log. Full output
        stays in the artifact store / Ctrl+L log; this is the at-a-glance preview."""
        if isinstance(output, dict):
            text = ""
            for k in self._SNIPPET_TEXT_KEYS:
                v = output.get(k)
                if isinstance(v, str) and v.strip():
                    text = v
                    break
            if not text:                              # structured-only (nmap hosts, ffuf, …)
                slim = {k: v for k, v in output.items()
                        if k != "_command" and v not in (None, "", [], {})
                        and not (isinstance(v, str) and not v.strip())}
                text = json.dumps(slim, default=str) if slim else ""
        else:
            text = str(output or "")

        lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            return []
        shown = lines[:self._SNIPPET_MAX_LINES]
        out = [ln[:self._SNIPPET_MAX_WIDTH] + ("…" if len(ln) > self._SNIPPET_MAX_WIDTH else "")
               for ln in shown]
        extra = len(lines) - len(shown)
        if extra > 0:
            out.append(f"… +{extra} more line(s) — Ctrl+L / read_artifact for full output")
        return out

    def _handle_event(self, event: dict) -> None:
        # `_replaying` is set while re-rendering a loaded assessment's saved event
        # stream: render every activity line exactly as live, but suppress the state
        # mutations (findings, status, token counters, hold flags) — the panels are
        # repopulated separately from the saved snapshot, and counters must not move.
        t = event.get("type")

        if t == "agent_reasoning":
            text = event.get("text", "").strip()
            if text:
                for line in text.splitlines():
                    if line.strip():
                        self._activity(f"  [dim]│[/dim] [italic]{markup_escape(line)}[/italic]", cap=False)

        elif t == "tool_start":
            name   = event["name"]
            inputs = event.get("inputs", {})
            self._pane_gap()
            if name == "run_script":
                # Don't dump the script blob — show its purpose so the operator
                # can follow what an ad-hoc script is actually doing.
                purpose = str(inputs.get("purpose", "")).strip() or "(no purpose given)"
                lang    = inputs.get("language", "")
                self._activity(f"[cyan]▶ run_script[/cyan] [dim]({markup_escape(str(lang))})[/dim]  {markup_escape(purpose)}")
            else:
                brief = ", ".join(
                    f"{markup_escape(str(k))}={markup_escape(repr(str(v)[:40]))}"
                    for k, v in list(inputs.items())[:2]
                )
                self._activity(f"[cyan]▶ {name}[/cyan]  [dim]{brief}[/dim]")

        elif t == "tool_done":
            out = event.get("output")
            # Command + summary go to BOTH pane and full log.
            if event.get("command_str"):
                self._activity(f"  [dim]$ {markup_escape(event['command_str'])}[/dim]")
            if event.get("summary"):
                self._activity(f"  [green]✓[/green] {markup_escape(event['summary'])}")
            # Pane preview: a few lines, secret-shaped values scrubbed so a not-yet-
            # recorded credential can't flash in the clear here.
            for ln in self._output_snippet(out):
                self._pane_only(f"[dim]┃ {markup_escape(_scrub_secretish(ln))}[/dim]")
            # Full output goes to the Ctrl+L log only (never truncated in the pane).
            full = _result_text(out)
            if full.strip():
                self._detail_only(full)
            if isinstance(out, dict) and out.get("script_file"):
                self._activity(f"  [dim]↳ script saved: {markup_escape(str(out['script_file']))}[/dim]")

        elif t == "tool_cached":
            self._activity(
                f"  [dim]↩ {event['name']}  (cache hit — {markup_escape(event.get('summary', ''))})[/dim]"
            )

        elif t == "tool_error":
            self._activity(f"  [red]✗ {event['name']}: {markup_escape(str(event['error']))}[/red]")

        elif t == "annotation":
            sev      = event["severity"]
            title    = event["title"]
            verified = event.get("verified", False)
            col      = _SEV_COLOR.get(sev, "white")
            tag      = "CONFIRMED" if verified else "potential"
            self._activity(f"  [{col}][{tag}][/{col}] [{sev.upper()}] {title}")
            if not self._replaying:        # findings come from the saved runs on load
                self._add_finding({
                    "id":          event.get("finding_id", ""),
                    "title":       title,
                    "severity":    sev,
                    "verified":    verified,
                    "type":        event.get("ftype", ""),
                    "description": event.get("description", ""),
                    "target":      event.get("target", ""),
                    "evidence":    event.get("evidence", {}),
                })

        elif t == "agent_start":
            if not self._replaying:
                self._current_agent  = event["agent"]
                self._current_target = event["target"]
                self._update_status()
            self._activity(
                f"\n[bold cyan]── {event['agent']} ──[/bold cyan]  {event['target']}"
            )

        elif t == "agent_done":
            agent  = event["agent"]
            n      = event["findings_count"]
            cost   = event.get("cost", 0)
            status = event.get("status", "complete")
            tail   = f"{n} finding(s)  [dim]${cost:.4f}[/dim]"
            if status == "max_turns":
                # Forced stop — agent ran out of turns before finishing. This is
                # NOT a clean completion; flag it so a truncated run is obvious.
                limit = event.get("max_turns")
                cap   = f" ({limit})" if limit else ""
                self._activity(
                    f"[yellow]⚠ {agent} hit max turns{cap} — stopped before finishing "
                    f"(may be truncated)[/yellow]  {tail}"
                )
            elif status == "concluded":
                self._activity(f"[green]■ {agent} concluded — objective met[/green]  {tail}")
            else:
                self._activity(f"[green]■ {agent} complete[/green]  {tail}")

        elif t == "token_update":
            if not self._replaying:        # don't move live counters when replaying
                self._total_tokens["input"]      += event.get("input_delta", 0)
                self._total_tokens["output"]     += event.get("output_delta", 0)
                self._total_tokens["cache_read"] += event.get("cache_read_delta", 0)
                self._total_cost                 += event.get("cost_delta", 0.0)
                self._update_status()

        elif t == "api_retry":
            self._activity(
                f"[yellow]⟳ {event['reason']} — retrying in {event['wait']:.0f}s "
                f"(attempt {event['attempt']}/5)[/yellow]"
            )

        elif t == "loop_nudge":
            self._activity(
                f"  [yellow]↻ nudge[/yellow] [dim]repeated call(s): {markup_escape(event.get('detail', ''))} "
                f"— agent told to change approach[/dim]"
            )

        elif t == "operator_interrupt":
            self._activity(f"[magenta]⚡ Operator:[/magenta] {event.get('message', '')}")

        elif t == "followup_queued":
            self._activity(
                f"  [magenta]→ followup:[/magenta] {event.get('agent_name')} on {event.get('target')}"
            )

        elif t == "followup_rejected":
            self._activity(
                f"  [yellow]✗ followup rejected — out of scope:[/yellow] "
                f"{event.get('agent_name')} on {event.get('target')}"
                f"  [dim]/scope add {event.get('target')} to approve[/dim]"
            )

        elif t == "plan_recorded":
            label = event.get("surface_label", "") or event.get("surface_id", "")
            self._activity(
                f"  [magenta]▣ plan:[/magenta] {event.get('item_count', 0)} item(s) for {markup_escape(str(label))}"
            )
            for item in event.get("items", [])[:8]:
                tech = item.get("technique", "")
                tag  = f"[{markup_escape(tech)}] " if tech else ""
                self._activity(f"    [dim]·[/dim] {tag}{markup_escape(item.get('action', ''))}")

        elif t == "surface_registered":
            self._activity(
                f"  [magenta]◆ surface:[/magenta] {markup_escape(event.get('label', ''))}"
                f"  [dim]({event.get('origin', '')})[/dim]"
            )

        elif t == "surface_rejected":
            self._activity(
                f"  [yellow]✗ surface rejected — out of scope:[/yellow] {markup_escape(event.get('host', ''))}"
            )

        elif t == "artifact_stored":
            field = event.get("field")
            what  = f"{event.get('tool', '')}.{field}" if field else event.get("tool", "")
            self._activity(
                f"  [dim]⛁ {markup_escape(str(what))} → artifact {event.get('artifact_id', '')} "
                f"({event.get('lines', 0)} lines) — agent can grep/read it[/dim]"
            )

        elif t == "agent_held":
            if not self._replaying:
                self._agent_held = True
            self._activity("  [yellow]⏸ agent held — type guidance, then /continue or /skip[/yellow]")

        elif t == "agent_resumed":
            if not self._replaying:
                self._agent_held = False
            self._activity("  [green]▶ agent resumed with operator guidance[/green]")

        elif t == "agent_skipped":
            if not self._replaying:
                self._agent_held = False
            self._activity("  [yellow]⏭ agent skipped — advancing to next[/yellow]")

        elif t == "job_started":
            info = _compact_inputs(event.get("inputs"))
            line = (f"  [magenta]▸[/magenta] {markup_escape(event.get('name', ''))} "
                    f"[dim]({event.get('job_id', '')})[/dim]")
            if info:
                line += f"  [dim]{markup_escape(info)}[/dim]"
            self._activity(line)

        elif t == "job_done":
            if event.get("status") == "failed":
                self._activity(
                    f"  [yellow]⏗ job {markup_escape(event.get('name', ''))} failed:[/yellow] "
                    f"{markup_escape(str(event.get('error', '')))}"
                )
            else:
                self._activity(
                    f"  [magenta]⏗ job done:[/magenta] {markup_escape(event.get('name', ''))} "
                    f"[dim]({event.get('runtime', 0):.0f}s)[/dim]  [green]✓[/green] "
                    f"{markup_escape(event.get('summary', ''))}"
                )

        elif t == "jobs_flushing":
            self._activity(
                f"[dim]Waiting on {event.get('count', 0)} background job(s) before reporting…[/dim]"
            )

    # ── Background workers ────────────────────────────────────────────────────

    def _confirm_exploitation_from_worker(self, agent_name: str, findings: list) -> str:
        """Block the worker thread on an operator y/n/a decision.

        Pushes ExploitConfirmModal on the UI thread and waits for its callback.
        Returns "y", "n", or "a".
        """
        answer: dict = {}
        done = threading.Event()
        relevant = [
            {"severity": f.severity, "title": f.title}
            for f in findings
            if f.severity in ("medium", "high", "critical")
        ]

        def _show() -> None:
            def _cb(ans: str | None) -> None:
                answer["v"] = ans or "n"
                done.set()
            self.push_screen(ExploitConfirmModal(agent_name, relevant), callback=_cb)

        self.call_from_thread(_show)
        done.wait()
        return answer.get("v", "n")

    def _confirm_tool_from_worker(self, tool_name: str, inputs: dict) -> str:
        """Block the worker thread on an operator y/n decision for a high-impact tool."""
        answer: dict = {}
        done = threading.Event()

        def _show() -> None:
            def _cb(ans: str | None) -> None:
                answer["v"] = ans or "n"
                done.set()
            self.push_screen(ToolGateModal(tool_name, inputs), callback=_cb)

        self.call_from_thread(_show)
        done.wait()
        return answer.get("v", "n")

    def _drain_stale_interrupts(self) -> None:
        """Discard instructions typed after the previous run ended — they must
        not leak into a new engagement."""
        while True:
            try:
                self._interrupt_queue.get_nowait()
            except queue.Empty:
                break

    def _make_log_cb(self):
        """Build the orchestrator log callback that fans events out to the UI."""
        _prev_tokens: dict[str, dict] = {}

        def log_cb(ev: dict) -> None:
            t = ev.get("type")
            if t == "token_update":
                run_id = ev.get("run_id", "_")
                prev   = _prev_tokens.get(run_id, {"input": 0, "output": 0, "cache_read": 0, "cost": 0.0})
                delta  = {
                    "type":             "token_update",
                    "input_delta":      max(0, ev.get("input", 0)      - prev["input"]),
                    "output_delta":     max(0, ev.get("output", 0)     - prev["output"]),
                    "cache_read_delta": max(0, ev.get("cache_read", 0) - prev["cache_read"]),
                    "cost_delta":       max(0.0, ev.get("cost", 0.0)   - prev["cost"]),
                }
                _prev_tokens[run_id] = {
                    "input": ev.get("input", 0), "output": ev.get("output", 0),
                    "cache_read": ev.get("cache_read", 0), "cost": ev.get("cost", 0.0),
                }
                self.post_message(PentestApp.PipelineEvent(delta))
            elif t == "state_update":
                recon = ev.get("recon", {})
                creds = ev.get("credentials", [])
                host_names = recon.get("host_names", {})
                # The Service/App/Tech detail comes from the agent via record_service
                # (the "service" event below); nmap only seeds IP/port/service/banner
                # + hostname here.
                for p in recon.get("open_ports", []):
                    if p.get("host"):
                        entry = dict(p)
                        entry["hostname"] = host_names.get(p["host"], "")
                        self.post_message(PentestApp.Port(p["host"], entry))
                # Surfaces with a concrete port also feed the Hosts table (so a
                # service the agent registered shows up even if nmap missed it).
                # Portless surfaces (e.g. the bare target) are skipped — they'd
                # only add an empty Host row with no port/service.
                for s in ev.get("surfaces", []):
                    if s.get("host") and s.get("port"):
                        self.post_message(PentestApp.Port(s["host"], {
                            "host":     s["host"],
                            "port":     s.get("port"),
                            "protocol": "tcp",
                            "service":  s.get("service", ""),
                            "version":  "",
                        }))
                for host_ip, os_str in recon.get("os_info", {}).items():
                    if os_str:
                        self.post_message(PentestApp.OsInfo(host_ip, os_str))
                for c in creds:
                    self.post_message(PentestApp.Cred(
                        secret_type=c.get("secret_type", ""),
                        username=c.get("username", "") or "",
                        secret=c.get("secret", ""),
                        secret_masked=c.get("secret_masked", ""),
                        secret_format=c.get("secret_format", ""),
                        secret_hash=c.get("secret_hash", ""),
                        realm=c.get("realm", ""),
                        service=c.get("service", ""),
                        locations=c.get("locations", []),
                        verified=c.get("verified", False),
                    ))
                leads = ev.get("leads")
                if leads is not None:
                    self._open_leads = leads
                    self.call_from_thread(self._refresh_next_steps)
            elif t == "shell_connected":
                sid = ev.get("session_id", "")
                addr = ev.get("addr", "")
                if sid:
                    self.post_message(PentestApp.Shell(sid, addr))
                self.post_message(PentestApp.Activity(
                    f"  [bold green]⚡ shell[/bold green] connected {addr}  [dim]id={sid}[/dim]"
                ))
            elif t == "credential":
                # record_identity fired with a secret — update Creds + Identities tabs
                self.post_message(PentestApp.Cred(
                    secret_type=ev.get("secret_type", ""),
                    username=ev.get("username", "") or "",
                    secret=ev.get("secret", ""),
                    secret_masked=ev.get("secret_masked", ""),
                    secret_format=ev.get("secret_format", ""),
                    secret_hash=ev.get("secret_hash", ""),
                    realm=ev.get("realm", ""),
                    service=ev.get("service", ""),
                    locations=ev.get("locations", []),
                    verified=ev.get("verified", False),
                ))
                # Surface the source line + context that this secret came from — MASKED
                secret = ev.get("secret", "")
                masked = ev.get("secret_masked", "") or "***"
                if secret:
                    for _name, _cmd, _text in reversed(self._recent_outputs):
                        sl = _evidence_slice(_text, secret, 3)
                        if sl:
                            self.post_message(PentestApp.Activity(
                                f"  [dim]evidence · {markup_escape((_cmd or _name)[:70])}[/dim]"))
                            for ln in sl:
                                safe  = markup_escape(ln.replace(secret, masked))
                                style = "yellow" if ln.startswith("► ") else "dim"
                                self.post_message(PentestApp.Activity(f"    [{style}]{safe}[/{style}]"))
                            break
                _u = ev.get("username", "")
                _tag = "✓" if ev.get("verified") else "?"
                _stype = ev.get("secret_type") or ev.get("cred_type") or "password"
                self.post_message(PentestApp.Activity(
                    f"  [magenta]🔑 cred[/magenta] \\[{_stype}] "
                    f"{(_u + ':') if _u else ''}{ev.get('secret_masked', '')} {_tag}"
                    + (f"  [dim]@ {ev.get('location')}[/dim]" if ev.get("location") else "")
                ))
            elif t == "identity":
                # Username discovered without a secret — Identities tab only
                _u = ev.get("username", "")
                _svc = ev.get("service", "")
                _realm = ev.get("realm", "")
                _svc_str = f" ({_svc})" if _svc else ""
                _realm_str = f" \\[{_realm}]" if _realm else ""
                self.post_message(PentestApp.Activity(
                    f"  [magenta]👤 identity[/magenta]{_svc_str}{_realm_str} {_u}"
                ))
                self._add_identity(ev)
            elif t == "service":
                self.post_message(PentestApp.Service(
                    host=ev.get("host", ""), port=ev.get("port"),
                    service=ev.get("service", ""), app=ev.get("app", ""),
                    version=ev.get("version", ""), tech=ev.get("tech", ""),
                    os=ev.get("os", ""), hostname=ev.get("hostname", ""),
                    vhost=ev.get("vhost", ""), bind=ev.get("bind", ""),
                ))
                fp = (f"{ev.get('app','')} {ev.get('version','')}".strip()) if ev.get("app") else ""
                bits = [x for x in (ev.get("service"), fp, ev.get("tech"), ev.get("os")) if x]
                where = f"{ev.get('host','')}" + (f":{ev.get('port')}" if ev.get("port") else "")
                self.post_message(PentestApp.Activity(
                    f"  [cyan]⊙ service[/cyan] {where}  [dim]{' · '.join(bits)}[/dim]"
                ))
            elif t == "flag":
                self.post_message(PentestApp.Flag(
                    value=ev.get("value", ""),
                    location=ev.get("location", ""),
                    verified=ev.get("verified", False),
                ))
                self.post_message(PentestApp.Activity(
                    f"  [bold green]🚩 FLAG[/bold green] {ev.get('value', '')}"
                    + (f"  [dim]@ {ev.get('location')}[/dim]" if ev.get("location") else "")
                ))
            elif t == "tool_done":
                # Buffer the output so a credential/finding recorded right after can
                # surface its source line. Done here (sequential worker thread) so the
                # buffer is ready before the following credential event is processed.
                _text = _result_text(ev.get("output"))
                if _text.strip():
                    self._recent_outputs.append(
                        (ev.get("name", ""), ev.get("command_str", ""), _text))
                    del self._recent_outputs[:-6]
                self.post_message(PentestApp.PipelineEvent(ev))
            elif t == "warning":
                self.post_message(PentestApp.Activity(
                    f"  [bold yellow]warn:[/bold yellow] {ev.get('message', '?')}"))
            else:
                self.post_message(PentestApp.PipelineEvent(ev))

        return log_cb

    @work(thread=True)
    def _run_pipeline(self, brief, _resume_from: Optional[dict] = None) -> None:
        """Drive a full engagement through the Enum→Plan→Exploit→Validate loop."""
        from core.config import get as cfg_get

        self._stop_flag.clear()
        self._end_flag.clear()
        self._drain_stale_interrupts()
        # Fresh engagement → wipe the previous assessment's board (not on resume).
        if not _resume_from:
            self.call_from_thread(self._reset_assessment_view)
        self.post_message(PentestApp.Running(True))

        target = brief.primary_target or ""
        try:
            max_turns            = int(cfg_get("agent_turns", 20))
            confirm_exploitation = bool(cfg_get("confirm_exploit", True))

            # ── state: fresh or resumed ──────────────────────────────────────
            if _resume_from:
                state      = _resume_from["state"]
                assessment = _resume_from["assessment"]
                prior_runs = list(_resume_from.get("runs", []))
            else:
                state = EngagementState(target=target)
                state.scope_targets = list(dict.fromkeys([target] + brief.targets))
                state.out_of_scope  = list(brief.out_of_scope)
                state.tech_context  = brief.tech_context
                state.focus_areas   = list(brief.focus_areas)
                # Seed identities from the brief and any manual /cred adds
                for c in list(brief.credentials) + list(self._manual_creds):
                    if c.get("secret") or c.get("secret_hash"):
                        state.add_identity(
                            username=c.get("username"),
                            secret=c.get("secret", ""),
                            secret_hash=c.get("secret_hash", ""),
                            secret_type=c.get("secret_type") or c.get("cred_type", "password"),
                            service=c.get("service", ""),
                            realm=c.get("realm", ""),
                            locations=[c["location"]] if c.get("location") else [],
                            source_agent="brief", verified=False,
                        )
                assessment = Assessment(target=target, objective=brief.objective)
                prior_runs = []

            self._current_state = state

            # Everything this assessment produces lives under ONE folder:
            # assessments/assessment_<id>_<target>/ — json, state, logs, report,
            # scripts/, artifacts/, scratch/. set_assessment_dir also points tool
            # tempfiles + run_script + the artifact store inside it.
            adir            = set_assessment_dir(assessment.id, target)
            assessment_path = adir / "assessment.json"
            state_path      = adir / "state.json"
            self._current_assessment_dir = adir

            def _save_state_snapshot() -> None:
                # Masked panel snapshot (hosts/creds/flags/ledger) so /load can
                # rebuild the TUI later. Never blocks or breaks the engagement.
                try:
                    state_path.write_text(
                        json.dumps(state.state_snapshot(), indent=2), encoding="utf-8")
                except Exception:
                    pass
            pid_path = adir / "running.pid"
            try:
                pid_path.write_text(str(os.getpid()), encoding="utf-8")
            except Exception:
                pass
            logger = SessionLogger(adir / "engagement.log")
            self._session_logger = logger
            if _resume_from:
                logger.log("note", {"text": "── resumed after account limit ──"})
            else:
                logger.header(target, brief.objective, persona=self._active_persona, mode="pipeline")
                if brief.out_of_scope:
                    logger.log("note", {"text": f"out of scope: {', '.join(brief.out_of_scope)}"})
            self.post_message(PentestApp.Activity(f"[dim]Log: {logger.path}[/dim]"))

            def _on_retry(attempt: int, wait: float, reason: str) -> None:
                self.post_message(PentestApp.PipelineEvent({
                    "type": "api_retry", "attempt": attempt, "wait": wait, "reason": reason,
                }))

            llm          = LLMClient(on_retry=_on_retry)
            registry     = build_registry()
            orchestrator = Orchestrator(
                llm, registry, adir,        # everything (debug log, run saves) into the folder
                log_callback=self._make_log_cb(), quiet=True,
                engagement_state=state,
                interrupt_queue=self._interrupt_queue,
                control_queue=self._control_queue,
                active_persona=self._active_persona,
                save_individual_runs=False,
                session_logger=logger,
                artifact_store=ArtifactStore(adir / "artifacts"),
                tool_confirm_cb=self._confirm_tool_from_worker,
            )
            self._orchestrator = orchestrator   # for /job list|kill from the UI

            # The active persona may pin the routable agent set (CTF → generalist
            # spine only), so specialist routing can't fork work off the generalist.
            from core.agent_loader import persona_agents
            all_agents = persona_agents(self._active_persona, AGENTS_DIR, load_all_agents())

            # ── driver callbacks ─────────────────────────────────────────────
            def emit_activity(text: str) -> None:
                self.post_message(PentestApp.Activity(f"[bold cyan]{text}[/bold cyan]"
                                                      if text.startswith("──") else text))

            def control() -> str:
                if self._stop_flag.is_set():
                    return "stop"
                if self._end_flag.is_set():
                    return "end"
                return "continue"

            def on_run_complete(eng_run) -> None:
                assessment.runs.append(eng_run)
                try:
                    assessment_path.write_text(assessment.model_dump_json(indent=2), encoding="utf-8")
                except Exception:
                    pass
                _save_state_snapshot()
                for f in eng_run.findings:
                    self.post_message(PentestApp.Finding(f.model_dump()))

            driver_kwargs = dict(
                max_turns=max_turns,
                confirm_exploitation=confirm_exploitation,
                max_cycles_per_surface=cfg_get("cycles_per_surface", 4),
                max_total_cycles=cfg_get("total_cycles", 40),
                max_surfaces=cfg_get("surfaces", 50),
                emit_activity=emit_activity,
                confirm_cb=self._confirm_exploitation_from_worker,
                control=control,
                on_run_complete=on_run_complete,
            )
            # FrontierDriver works the single hottest lead toward the objective —
            # confirm→advance the frontier, dead end→release, objective→halt (ctf)
            # or carry into breadth (pentest). parallel_enabled only sets the
            # fan-out WIDTH (off → serial focus, one lead at a time).
            from core.frontier_driver import FrontierDriver
            parallel = cfg_get("parallel", False)
            if parallel:
                emit_activity(
                    f"◎ Frontier engagement — hottest lead to the objective; fan-out "
                    f"×{cfg_get('surface_fanout', 3)}, ≤{cfg_get('parallel_agents', 3)} "
                    "agents at once.")
            else:
                emit_activity(
                    "◎ Frontier engagement — driving the hottest lead to the objective "
                    "(serial focus). Confirm→advance, dead end→release, objective→halt.")
            # Autonomous pentest/pentest-ctf requires at least one limit — no natural
            # "done" signal without a wall-clock or cost bound it runs forever.
            if self._active_persona in ("pentest", "pentest-ctf") and not cfg_get("time_limit") and not cfg_get("cost_limit"):
                emit_activity(
                    "[red]⛔ Autonomous engagement requires a time limit or cost cap.[/red] "
                    "Set at least one with [bold cyan]/config time_limit 1h[/bold cyan] "
                    "or [bold cyan]/config cost_limit 5.0[/bold cyan] then re-run.")
                return

            driver = FrontierDriver(
                orchestrator, all_agents, state, brief,
                frontier_max_actions=cfg_get("frontier_actions", None),
                attempts_cap=cfg_get("frontier_attempts", 3),
                surface_fanout=cfg_get("surface_fanout", 3) if parallel else 1,
                hypothesis_fanout=cfg_get("hypothesis_fanout", 3) if parallel else 1,
                hypothesis_worker_turns=cfg_get("hypothesis_turns", 12),
                **driver_kwargs,
            )
            # On resume, seed the driver with findings already gathered so cross-run
            # dedup and the final report account for them.
            driver.all_findings = [f for r in prior_runs for f in r.findings]
            driver.runs = []

            interrupted = False
            termination = None      # report Limitations reason; None → ask the driver
            try:
                driver.run()
            except APIAccountLimitError as e:
                with self._pipeline_lock:
                    self._pipeline_resume = {
                        "brief": brief, "state": state, "assessment": assessment,
                        "runs": prior_runs + driver.runs,
                    }
                interrupted = True
                termination = "account_limit"
                self.post_message(PentestApp.Activity(
                    f"[red]⛔ {e}[/red]\n  Top up and type [bold cyan]/continue[/bold cyan] to resume."
                ))
            except APIConnectionError as e:
                # A dropped connection is resumable — save the engagement so /continue
                # picks it up when the network is back, rather than tearing it all down.
                with self._pipeline_lock:
                    self._pipeline_resume = {
                        "brief": brief, "state": state, "assessment": assessment,
                        "runs": prior_runs + driver.runs,
                    }
                interrupted = True
                termination = "connection_lost"
                self.post_message(PentestApp.Activity(
                    f"[red]⛔ {e}[/red]\n  Check connectivity, then type [bold cyan]/continue[/bold cyan] to resume."
                ))
            except APIAuthError as e:
                interrupted = True
                termination = "auth_failed"
                self.post_message(PentestApp.Activity(f"[red]⛔ {e}[/red]"))
            except ModelRefusalError as e:
                # Resumable like an account limit: the block is the model/persona
                # combination, not the engagement state, so switching models and
                # continuing picks up right where this run left off.
                with self._pipeline_lock:
                    self._pipeline_resume = {
                        "brief": brief, "state": state, "assessment": assessment,
                        "runs": prior_runs + driver.runs,
                    }
                interrupted = True
                termination = "model_refused"
                self.post_message(PentestApp.Activity(
                    f"[red]⛔ {e}[/red]\n  Switch models with [bold cyan]/agent set model "
                    f"<model>[/bold cyan], then [bold cyan]/continue[/bold cyan] to resume."
                ))

            if termination is None:
                termination = driver.termination_reason   # paused / ended_early / cycle_cap / completed
            completed_runs = prior_runs + driver.runs

            # A /pause saves the same resume state as an account-limit halt, so
            # /continue re-enters the surface loop where it left off (surfaces,
            # cycle counts, and findings intact).
            if driver.stopped and not interrupted:
                with self._pipeline_lock:
                    self._pipeline_resume = {
                        "brief": brief, "state": state, "assessment": assessment,
                        "runs": completed_runs,
                    }
                self.post_message(PentestApp.Activity(
                    "[cyan]⏸ Paused.[/cyan]  Type [bold cyan]/continue[/bold cyan] to resume where it left off."))

            # ── finalise ─────────────────────────────────────────────────────
            assessment.end_time = now_utc()
            assessment.status = "interrupted" if (interrupted or driver.stopped) else "complete"
            try:
                assessment_path.write_text(assessment.model_dump_json(indent=2), encoding="utf-8")
            except Exception:
                pass
            try:
                pid_path.unlink(missing_ok=True)
            except Exception:
                pass
            _save_state_snapshot()

            with self._pipeline_lock:
                self._current_assessment      = assessment
                self._current_assessment_path = assessment_path
                self._last_pipeline_runs      = list(completed_runs)
                self._last_pipeline_target    = target

            all_findings = assessment.merged_findings()
            if not interrupted and not driver.stopped:
                summary = (f"{len(all_findings)} finding(s)  "
                           f"[dim]surfaces: {len(state.surfaces)}  cycles: {driver.total_cycles}  "
                           f"creds: {len(state.identities)}[/dim]")
                label = "■ Engagement ended (/end)" if driver.ended_early else "■ Engagement complete"
                mode_note = ("" if brief.exploitation_allowed else
                             "  [yellow](assessment only — exploitation was not enabled)[/yellow]")
                self.post_message(PentestApp.Activity(f"\n[bold green]{label}[/bold green]  {summary}{mode_note}"))

            # Produce the report file however the engagement ended — EXCEPT on a pure
            # /pause, which is a temporary halt resumed with /continue. The write-up
            # is generated when the engagement actually finishes or is /end-ed; an
            # account/auth limit still reports (with a Limitations note). The in-
            # pipeline report agent is skipped on pause too, so this stays consistent.
            paused = driver.stopped and not interrupted
            from core.config import get as _cfg_get
            if all_findings and not paused and _cfg_get("reporting", True):
                self._generate_pipeline_report(
                    target, completed_runs,
                    persistence=[p.model_dump() for p in state.persistence],
                    termination=termination,
                    persona=self._active_persona)
            elif all_findings and not paused:
                self.post_message(PentestApp.Activity(
                    "[dim]Reporting is OFF (/report on to re-enable) — no report generated. "
                    "Run /report to make one on demand.[/dim]"))

        except Exception as e:
            self.post_message(PentestApp.Activity(f"[red]Error: {e}[/red]"))
        finally:
            # Teardown on a TERMINAL end (complete / /end / error) — but NOT on a
            # resumable halt (/pause or account-limit), which keeps its jobs and
            # local changes for /continue. Kill outstanding background work and
            # revert local machine changes (the /etc/hosts vhost entries we added).
            orch = self._orchestrator
            with self._pipeline_lock:
                resumable = self._pipeline_resume is not None
            if orch is not None and not resumable:
                self._cleanup_engagement(orch)
            self._stop_flag.clear()
            self._end_flag.clear()
            self._current_state = None
            self._session_logger = None
            self._orchestrator = None
            self._agent_held = False
            self.post_message(PentestApp.Running(False))

    def _cleanup_engagement(self, orch) -> None:
        """Terminal-end teardown: stop every outstanding background job/process and
        revert local machine changes. Target-side changes (planted keys/users) are
        listed in the report's Cleanup Required section for the operator — not
        auto-reverted here, since reverting on a remote host can fail or hang."""
        try:
            res = orch._jobs.kill_all()
            if res.get("jobs"):
                self.post_message(PentestApp.Activity(
                    f"[dim]  teardown — killed {res['jobs']} background job(s), "
                    f"{res.get('processes', 0)} process(es).[/dim]"))
        except Exception:
            pass
        try:
            orch._procs.kill_all()          # backstop: any lingering registered proc
        except Exception:
            pass
        self._teardown_global()

    def _teardown_global(self) -> None:
        """Orch-independent teardown — port forwards, daemons, /etc/hosts. Safe to run
        without a live orchestrator (e.g. finalizing a halted engagement via /end)."""
        try:
            from tools.port_forward import stop_all as _stop_tunnels
            res = _stop_tunnels()           # close any SSH pivots/port forwards still open
            if res.get("stopped"):
                self.post_message(PentestApp.Activity(
                    f"[dim]  teardown — closed {res['stopped']} port forward(s).[/dim]"))
        except Exception:
            pass
        try:
            from tools.run_daemon import stop_all as _stop_daemons
            res = _stop_daemons()           # kill responder/ntlmrelayx/mitm6 still running
            if res.get("stopped"):
                self.post_message(PentestApp.Activity(
                    f"[dim]  teardown — stopped {res['stopped']} daemon(s).[/dim]"))
        except Exception:
            pass
        try:
            from tools.hosts_entry import hosts_entry
            out = hosts_entry("remove")     # drop every PDTMJ-AI-managed /etc/hosts line
            removed = out.get("removed") if isinstance(out, dict) else None
            if removed:
                self.post_message(PentestApp.Activity(
                    f"[dim]  teardown — reverted {len(removed)} /etc/hosts entr(ies).[/dim]"))
        except Exception:
            pass

    def _generate_pipeline_report(self, target: str, completed_runs: list,
                                  persistence: list | None = None,
                                  termination: str = "completed",
                                  persona: str = "") -> None:
        """Merge all pipeline runs and write a single HTML report into the
        assessment folder (falls back to results/ if no assessment dir is set)."""
        try:
            from reporting.formatter import generate_merged_report
            out_dir = self._current_assessment_dir or RESULTS_DIR
            op_name = ""
            iocs: list = []
            if persona in ("pentest", "redteam"):
                try:
                    from core.paths import OPS_DIR
                    active_op_file = OPS_DIR / ".active_op"
                    if active_op_file.exists():
                        op_name = active_op_file.read_text(encoding="utf-8").strip()
                    if op_name:
                        from core.engagement_store import EngagementStore
                        store, _, _ = EngagementStore.open_or_create(op_name)
                        iocs = store.load_iocs()
                        if iocs and persona == "redteam":
                            self._export_iocs_csv(op_name, iocs, OPS_DIR)
                except Exception:
                    pass
            hosts = []
            if self._current_state is not None and self._current_state.recon:
                hosts = self._current_state.recon.open_ports
            show_usage = persona == "pentest-ctf"
            if persona in ("pentest", "redteam"):
                from core.config import get as _cfg
                show_usage = bool(_cfg("exploitation", False)) and not bool(_cfg("confirm_exploit", True))
            path = generate_merged_report(completed_runs, out_dir, fmt="html",
                                          target=target, persistence=persistence,
                                          termination=termination,
                                          persona=persona, op_name=op_name, iocs=iocs,
                                          hosts=hosts, show_usage=show_usage)
            self.post_message(PentestApp.Activity(f"[green]HTML Report:[/green] {path}"))
        except Exception as e:
            self.post_message(PentestApp.Activity(f"[red]Report failed: {e}[/red]"))

    @staticmethod
    def _export_iocs_csv(op_name: str, iocs: list, ops_dir) -> None:
        import csv
        workspace = ops_dir / op_name / "ai_workspace"
        workspace.mkdir(parents=True, exist_ok=True)
        out = workspace / "iocs.csv"
        with out.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["ioc_type", "value", "context", "source", "timestamp"])
            writer.writeheader()
            for ioc in iocs:
                writer.writerow({
                    "ioc_type": getattr(ioc, "ioc_type", ""),
                    "value":    getattr(ioc, "value", ""),
                    "context":  getattr(ioc, "context", ""),
                    "source":   getattr(ioc, "source", ""),
                    "timestamp": str(getattr(ioc, "timestamp", "")),
                })

    @staticmethod
    def _rehydrate_report_state(state, assessment) -> None:
        """Regen loads only the masked state.json (no tool_log, no handoffs). Rebuild
        both from the full assessment runs so `build_context_block` can surface the real
        command history and each agent's own technical narrative to the report writer —
        the difference between re-narrating finding titles and re-synthesizing from the
        actual engagement. The runs were secret-redacted when stored, so this is safe."""
        from core.engagement_state import ToolLogEntry
        from core.pipeline import REPORT_AGENT
        for run in assessment.runs:
            for tc in run.tool_calls:
                out = tc.output
                out_s = ("" if out is None
                         else out if isinstance(out, str)
                         else json.dumps(out, default=str))
                state.tool_log.append(ToolLogEntry(
                    agent=run.agent,
                    tool_name=tc.tool_name,
                    command=tc.command_str or tc.tool_name,
                    summary=(out_s[:160].replace("\n", " ") if out_s
                             else (tc.error or "")[:160]),
                    truncated_output=out_s[:800],
                    timestamp=tc.timestamp,
                ))
            # Each agent's own close-out narrative is the richest "what happened" signal —
            # far more than the bare findings. Feed the report writer all of them (the
            # report agent's own prior narration is skipped to avoid echoing itself).
            if run.agent != REPORT_AGENT:
                state.add_handoff(
                    run.agent, run.technical_overview or run.summary
                    or run.executive_summary or "")

    @work(thread=True)
    def _resynthesize_report(self) -> None:
        """Re-run the report agent (LLM) against a loaded assessment's saved findings
        and write a fresh narrative report. Recovers a full write-up from a saved
        assessment without re-running the engagement. Guards are checked by the
        caller; this assumes a loaded assessment with findings exists."""
        self.post_message(PentestApp.Running(True))
        try:
            from core.pipeline import REPORT_AGENT
            assessment = self._current_assessment
            target     = assessment.target
            adir       = self._current_assessment_dir
            findings   = assessment.merged_findings()

            # Review-only state from the masked snapshot (creds masked, no tool_log).
            snap: dict = {}
            if adir and (adir / "state.json").exists():
                try:
                    snap = json.loads((adir / "state.json").read_text(encoding="utf-8"))
                except Exception:
                    snap = {}
            state = EngagementState.from_snapshot(snap) if snap else EngagementState(target=target)
            if not state.target:
                state.target = target
            # The masked state.json carries no tool_log/handoffs, so a bare regen would
            # write from findings alone — the same shallow report. Rebuild the evidence
            # trail and each agent's narrative from the full (already-redacted) runs so
            # the report agent re-synthesizes from the real engagement, not just titles.
            self._rehydrate_report_state(state, assessment)
            self._current_state = state

            ts       = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            out_dir  = adir or RESULTS_DIR
            logger   = SessionLogger(out_dir / f"resynth_report_{ts}.log")
            self._session_logger = logger
            self.post_message(PentestApp.Activity(
                f"[cyan]Re-synthesizing report from {len(findings)} saved finding(s)…[/cyan]"))

            llm       = LLMClient()
            registry  = build_registry()
            art_store = ArtifactStore(adir / "artifacts") if adir else None
            orchestrator = Orchestrator(
                llm, registry, out_dir, log_callback=self._make_log_cb(), quiet=True,
                engagement_state=state, active_persona=self._active_persona,
                session_logger=logger, artifact_store=art_store,
            )
            self._orchestrator = orchestrator
            report_def = load_agent(REPORT_AGENT, AGENTS_DIR)
            eng_run = orchestrator.run(report_def, target, None, max_turns=20,
                                       all_findings=findings)

            # Keep a single report run, persist the assessment, render fresh HTML.
            assessment.runs = [r for r in assessment.runs if r.agent != REPORT_AGENT] + [eng_run]
            if self._current_assessment_path:
                try:
                    self._current_assessment_path.write_text(
                        assessment.model_dump_json(indent=2), encoding="utf-8")
                except Exception:
                    pass
            self._generate_pipeline_report(
                target, assessment.runs, persistence=snap.get("persistence", []),
                persona=self._active_persona)
        except Exception as e:
            self.post_message(PentestApp.Activity(f"[red]Re-synthesis failed: {e}[/red]"))
        finally:
            self._orchestrator   = None
            self._current_state  = None
            self._session_logger = None
            self.post_message(PentestApp.Running(False))

    @work(thread=True)
    def _run_single(
        self, target: str, agent_name: str, objective: Optional[str] = None
    ) -> None:
        self._drain_stale_interrupts()
        self.post_message(PentestApp.Running(True))
        try:
            from core.config import get as cfg_get
            from core.orchestrator import _safe_filename_part
            max_turns = int(cfg_get("agent_turns", 20))
            state = EngagementState(target=target)
            self._current_state = state

            # A single-agent run gets its own assessment folder too, so all of its
            # output (log, scratch, artifacts, saved run) lives in one place — nothing
            # scattered to the global logs/ or results/ dirs. set_assessment_dir also
            # points transient tool tempfiles at the folder's scratch/.
            import uuid
            adir = set_assessment_dir(uuid.uuid4().hex[:8], target)
            self._current_assessment_dir = adir
            logger    = SessionLogger(adir / "engagement.log")
            self._session_logger = logger
            logger.header(target, objective, persona=self._active_persona,
                          mode=f"single:{agent_name}")
            self.post_message(PentestApp.Activity(f"[dim]Log: {logger.path}[/dim]"))
            for c in self._manual_creds:
                state.add_credential(
                    cred_type=c.get("cred_type", "password"), username=c.get("username"),
                    secret=c["secret"], service=c.get("service", ""),
                    location=c.get("service", ""),
                    source_agent="manual", verified=False,
                )

            llm       = LLMClient()
            registry  = build_registry()
            orchestrator = Orchestrator(
                llm, registry, adir,
                log_callback=self._make_log_cb(), quiet=True,
                engagement_state=state,
                interrupt_queue=self._interrupt_queue,
                control_queue=self._control_queue,
                active_persona=self._active_persona,
                session_logger=logger,
            )
            self._orchestrator = orchestrator   # for /job list|kill from the UI
            agent_def = load_agent(agent_name, AGENTS_DIR)
            eng_run   = orchestrator.run(agent_def, target, objective, max_turns=max_turns)
            with self._pipeline_lock:
                self._last_pipeline_runs   = [eng_run]
                self._last_pipeline_target = target
            for f in eng_run.findings:
                self.post_message(PentestApp.Finding(f.model_dump()))
            self.post_message(PentestApp.Activity(
                f"\n[bold green]■ {agent_name} complete[/bold green]  {len(eng_run.findings)} finding(s)"
            ))
        except Exception as e:
            self.post_message(PentestApp.Activity(f"[red]Error: {e}[/red]"))
        finally:
            self._current_state = None
            self._session_logger = None
            self._orchestrator = None
            self._agent_held = False
            self.post_message(PentestApp.Running(False))


# ── Helpers ───────────────────────────────────────────────────────────────────

def _strip_markup(text: str) -> str:
    return _MARKUP_RE.sub("", text)


_PANE_MAX_WIDTH = 240   # one long line (a huge command/one-liner output) floods the pane


def _pane_cap(msg: str) -> str:
    """Pane display string: keep the original markup when short; for a flooding one-liner
    return a width-capped, escaped head + ellipsis (Ctrl+L still holds the full line)."""
    plain = _strip_markup(msg)
    if len(plain) <= _PANE_MAX_WIDTH:
        return msg
    return markup_escape(plain[:_PANE_MAX_WIDTH].rstrip()) + " [dim]… (Ctrl+L for full)[/dim]"


def _compact_inputs(inputs) -> str:
    """One-line `key=val` summary of a tool's inputs for the job log/list view."""
    if not isinstance(inputs, dict):
        return ""
    parts = []
    for k, v in inputs.items():
        if k == "background" or v in (None, "", [], {}):
            continue
        if isinstance(v, (list, tuple)):
            v = ",".join(str(x) for x in v)
        s = str(v)
        if len(s) > 40:
            s = s[:37] + "…"
        parts.append(f"{k}={s}")
        if len(parts) >= 4:
            break
    return " ".join(parts)


def run_app() -> None:
    PentestApp().run()
