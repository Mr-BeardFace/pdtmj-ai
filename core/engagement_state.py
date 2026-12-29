from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from datetime import datetime
from core.timeutil import now_local
from urllib.parse import urlparse

from typing import ClassVar, Optional

from pydantic import BaseModel, Field, PrivateAttr

from core.models import Achievement, Surface, TestPlan, OperationalFact, Hypothesis, CoverageEntry
from core.utils import mask_secret

# Tools whose results should not be cached (side effects or stateful)
_NO_CACHE = {
    "http_request", "oob_listener", "impacket_ntlmrelay", "petitpotam",
    "coercer", "ssh_exec", "queue_followup", "annotate_finding",
}

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Service-class weights for surface prioritization — higher is worked first.
# The lesson from real engagements: SSH/telnet are credential *destinations*,
# not discovery surfaces, so they sit at the bottom; rich, frequently
# misconfigured services (web apps, object storage, databases) sit at the top.
_SERVICE_WEIGHT = {
    # object storage / web — rich, often anonymous, the usual entry point
    "minio": 78, "s3": 78,
    "http": 70, "https": 70, "http-alt": 70, "https-alt": 70, "http-proxy": 70,
    "www": 70, "ssl/http": 70, "http-rpc-epmap": 60,
    # data stores — high value, frequently exposed/misconfigured
    "mysql": 66, "ms-sql-s": 66, "mssql": 66, "postgresql": 66, "postgres": 66,
    "mongodb": 66, "mongod": 66, "redis": 66, "oracle": 66, "elasticsearch": 66,
    "couchdb": 66, "memcached": 64,
    # a domain controller, recognised as one consolidated surface — on a DC, AD is
    # THE attack surface, above the web ports that would otherwise outrank it.
    "active-directory": 75,
    # windows / active directory
    "smb": 60, "microsoft-ds": 60, "netbios-ssn": 58, "netbios": 58,
    "ldap": 58, "ldaps": 58, "kerberos": 54, "kerberos-sec": 54,
    # other network services worth a look before resorting to creds
    "ftp": 50, "ftps": 50, "nfs": 50, "rsync": 50, "snmp": 48, "smtp": 44,
    "rpcbind": 40, "rpc": 40,
    # interactive services — usually need credentials first, so lower
    "rdp": 32, "ms-wbt-server": 32, "vnc": 30, "telnet": 24,
    # credential destinations — almost never the way *in*; work last
    "ssh": 15,
}
_DEFAULT_SERVICE_WEIGHT = 36   # unknown/unfingerprinted service — middle of the pack

# Active Directory identity services — the ones that fold into a single "Domain
# Controller" surface. SMB is deliberately NOT here: shares/RID-cycling are a
# distinct vector worth their own cycle.
_AD_IDENTITY_SERVICES = {
    "kerberos", "kerberos-sec", "kpasswd",
    "ldap", "ldaps", "ldapssl", "globalcatldap", "globalcatldapssl",
}
_SMB_SERVICES = {"smb", "microsoft-ds", "netbios-ssn", "netbios"}


def _is_dc(services: set) -> bool:
    """A host is treated as a domain controller when it exposes Kerberos (88 is
    essentially DC-only) or LDAP alongside SMB."""
    svcs = {(s or "").lower() for s in services}
    has_krb  = bool(svcs & {"kerberos", "kerberos-sec"})
    has_ldap = bool(svcs & {"ldap", "ldaps", "ldapssl", "globalcatldap"})
    has_smb  = bool(svcs & _SMB_SERVICES)
    return has_krb or (has_ldap and has_smb)

# Severity → bonus for an unexploited lead sitting on a surface. Unverified
# findings weigh slightly more than verified ones because they are open threads.
_SEV_LEAD_BONUS = {"critical": 40, "high": 30, "medium": 16, "low": 5, "info": 0}


def service_weight(service: str) -> int:
    return _SERVICE_WEIGHT.get((service or "").strip().lower(), _DEFAULT_SERVICE_WEIGHT)


def _finding_on_surface(finding, surface) -> bool:
    """Best-effort attribution of a finding to a surface. Conservative: requires
    a port or service-name match so a host-wide finding does not wrongly boost
    every port on a multi-service host (e.g. an SSH surface gaining a MinIO lead)."""
    tgt = (getattr(finding, "target", "") or "").lower()
    title = (getattr(finding, "title", "") or "").lower()
    blob = f"{tgt} {title} {json.dumps(getattr(finding, 'evidence', {}) or {})[:400].lower()}"
    if surface.port and str(surface.port) in blob:
        return True
    svc = (surface.service or "").strip().lower()
    if svc and svc not in ("http", "https", "tcp", "") and svc in blob:
        return True
    if surface.component and surface.component.lower() in blob:
        return True
    return False


def surface_priority(surface, findings: list | None = None) -> int:
    """Numeric work-priority for a surface. Higher is worked first.

    score = service-class weight
          + best unexploited-lead bonus from findings attributable to the surface
          - a revisit penalty so a heavily-cycled surface drifts down
    """
    score = service_weight(surface.service)
    if findings:
        best = 0
        for f in findings:
            if _finding_on_surface(f, surface):
                bonus = _SEV_LEAD_BONUS.get(getattr(f, "severity", "info"), 0)
                # an open (unverified) lead is worth slightly more attention
                if not getattr(f, "verified", False):
                    bonus = int(bonus * 1.15)
                best = max(best, bonus)
        score += best
    score -= surface.cycles * 12
    return score


def _extract_host(target: str) -> str:
    """Reduce a target string (URL, host:port, bare host/IP/CIDR) to its host part."""
    t = target.strip().lower()
    if "://" in t:
        t = urlparse(t).hostname or t
    # host:port (but not IPv6 or CIDR)
    if ":" in t and t.count(":") == 1:
        host, _, port = t.rpartition(":")
        if port.isdigit():
            t = host
    return t.strip("[]")


def _is_loopback_host(value: str) -> bool:
    """True for the loopback/localhost of ANY machine — an ambiguous identity (target
    loopback vs the pivot's local forward vs the Kali box), so it must never be a
    recorded host. A loopback service is recorded under its host's real IP with bind."""
    h = _extract_host(value or "").split("%")[0]
    return h in ("localhost", "::1") or h.startswith("127.")


def internal_service_from_forward(result: dict):
    """(host, port, bind) for the internal service a port_forward 'start' exposes, or
    None (SOCKS/dynamic or incomplete). Loopback remote → host is the foothold with
    bind='loopback'; an internal IP → that host itself, no bind."""
    if result.get("action") != "start" or result.get("mode") == "dynamic":
        return None
    rhost = (result.get("remote_host") or "").strip()
    rport = result.get("remote_port")
    if not (rhost and rport):
        return None
    loop = _is_loopback_host(rhost)
    host = (result.get("foothold") or "").strip() if loop else rhost
    if not host:
        return None
    return {"host": host, "port": rport, "bind": "loopback" if loop else ""}


# Result fields that hold the human-meaningful output of a tool call, in priority
# order — used to keep a clean snippet (not the raw JSON envelope) so the next agent
# sees actual command output, not "exit 0  out: 1450b".
_TOOL_OUTPUT_KEYS = ("stdout", "output", "decoded", "exfil", "body", "response",
                     "result", "note", "summary", "stderr")


def _clean_output_snippet(result, cap: int = 1200) -> str:
    """A readable snippet of a tool result's actual output (preferred fields first;
    falls back to a compact JSON of non-internal keys), capped."""
    if not isinstance(result, dict):
        text = "" if result is None else str(result)
    else:
        chunks = [result[k].strip() for k in _TOOL_OUTPUT_KEYS
                  if isinstance(result.get(k), str) and result[k].strip()]
        if chunks:
            text = "\n".join(chunks)
        else:
            try:
                text = json.dumps({k: v for k, v in result.items()
                                   if not str(k).startswith("_")}, default=str)
            except Exception:
                text = str(result)
    text = text.strip()
    return (text[:cap] + "…") if len(text) > cap else text


class ToolLogEntry(BaseModel):
    agent: str
    tool_name: str
    command: Optional[str] = None
    summary: str = ""
    truncated_output: str = ""
    timestamp: datetime = Field(default_factory=lambda: now_local())


class Identity(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    username: Optional[str] = None
    realm: str = ""                 # auth scope: domain (NORTH), host (192.168.56.23), URL, etc.
    service: str = ""               # auth domain: AD, Local, Web, MSSQL, SSH, etc. (not protocol)
    secret: str = ""                # best-known usable form: cleartext password, token, API key
    secret_hash: str = ""           # original hash value preserved for PtH / pass-the-ticket
    secret_masked: str = ""         # operator-facing display form
    secret_format: str = ""         # format of secret_hash: NTLM, NetNTLMv2, Kerberos-AS-REP, JWT, rsa, …
    secret_type: str = ""           # password | hash | api_key | token | key
    locations: list[str] = []       # all confirmed-working hosts/endpoints
    port: Optional[int] = None
    source_agent: str = ""
    verified: bool = False
    notes: str = ""                 # e.g. "Domain Admin", "Standard User", "Service Account"
    timestamp: datetime = Field(default_factory=lambda: now_local())


# Backward-compat alias so existing imports/tests don't break during migration
Credential = Identity


def classify_flag_level(flag) -> str:
    """Return 'root', 'user', or '' for a flag (dict or Flag object).

    Priority: explicit ``level`` field → configurable location patterns → empty.
    """
    level = (flag.get("level", "") if isinstance(flag, dict)
             else getattr(flag, "level", ""))
    if level in ("root", "user"):
        return level

    loc = (flag.get("location", "") if isinstance(flag, dict)
           else getattr(flag, "location", "")).lower()
    if not loc:
        return ""

    from core.config import get as _cfg
    root_pats = _cfg("flag_root_patterns", ["root.txt", "/root"])
    user_pats = _cfg("flag_user_patterns", ["user.txt", "/home/"])

    for p in root_pats:
        if p.lower() in loc:
            return "root"
    for p in user_pats:
        if p.lower() in loc:
            return "user"
    return ""


class Flag(BaseModel):
    value: str                      # the captured flag string
    location: str = ""             # where it was found (challenge/host/path)
    level: str = ""                # "user" or "root" — agent-provided; empty = infer from location
    source_agent: str = ""
    verified: bool = False
    timestamp: datetime = Field(default_factory=lambda: now_local())


class AuthAttempt(BaseModel):
    service: str                    # ssh, smb, ftp, winrm, mssql, …
    host: str
    port: Optional[int] = None
    username: Optional[str] = None
    secret_masked: str = ""
    result: str = "unknown"        # success | fail | error
    source_agent: str = ""
    timestamp: datetime = Field(default_factory=lambda: now_local())


class PersistenceItem(BaseModel):
    """A change the engagement made to a target — planted OR modified — tracked as
    an IOC so the report lists what changed, where, when, and the exact revert
    steps. Don't leave anything altered or undocumented."""
    kind: str                       # authorized_key | user | reverse_shell | cron | scheduled_task | rdp | service | webshell | password_change | permission_change | template_change | config_change | file_edit | other
    host: str
    detail: str = ""               # what was planted/changed (key fingerprint, username, object + new value…)
    before: str = ""               # original state before the change, for restoration
    cleanup: str = ""              # exact command/steps to revert/remove and restore the original
    os: str = ""                   # linux | windows
    source_agent: str = ""
    timestamp: datetime = Field(default_factory=lambda: now_local())


class IdentifiedUser(BaseModel):
    """Deprecated — kept only for snapshot migration. Use Identity instead."""
    username: str
    service: str = ""
    host: str = ""
    notes: str = ""
    source_agent: str = ""

class ReconData(BaseModel):
    open_ports: list[dict] = []     # {host, port, protocol, service, version}
    os_info: dict[str, str] = {}    # ip → best OS guess
    host_names: dict[str, str] = {} # ip → resolved/PTR/vhost hostname
    users: list[str] = []           # legacy — kept for snapshot compat; not populated going forward
    identified_users: list[IdentifiedUser] = []  # legacy — kept for snapshot compat
    groups: list[str] = []
    shares: list[dict] = []         # {name, comment, access}


class EngagementState(BaseModel):
    target: str
    tool_log: list[ToolLogEntry] = []
    scan_cache: dict[str, dict] = {}    # cache_key → {summary, result}
    identities: list[Identity] = []
    flags: list[Flag] = []          # CTF flags captured during the engagement
    auth_attempts: list[AuthAttempt] = []   # who/what was tried against which service
    persistence: list[PersistenceItem] = [] # footholds planted (for cleanup/report)
    operational_facts: list[OperationalFact] = []  # confirmed act-on-this scaffolding (target/channel), NOT reported
    achievements: list["Achievement"] = []  # proven capabilities — changes what subsequent agents must demonstrate
    services: list[dict] = []        # agent-annotated service detail: {host,port,service,app,version,tech,os}
    scripts: list[dict] = []         # ad-hoc run_script library: {purpose,path,language,timestamp}
    handoffs: list[dict] = []        # per-agent close-out notes for the next agent: {agent,summary}
    recon: ReconData = Field(default_factory=ReconData)
    followup_queue: list[dict] = []     # {agent_name, target, context}
    # Operator-approved scope. Seeded with the engagement target; expanded
    # via /scope add. Followups to targets outside this list are rejected.
    scope_targets: list[str] = []
    # Explicit exclusions from the engagement brief — rejected even if they
    # would otherwise match an in-scope CIDR/domain.
    out_of_scope: list[str] = []
    swept_hosts: set[str] = set()   # hosts already covered by a broader subnet sweep

    # Operator brief — injected verbatim into every agent's context block.
    tech_context: str = ""
    focus_areas: list[str] = []

    # Set (to a reason) when an agent declares the objective achieved (root, RCE,
    # the root flag, …). The loop stops opening new work and proceeds to reporting.
    concluded: Optional[str] = None

    # Attack surfaces the Enum→Plan→Exploit→Validate loop cycles on.
    surfaces: list[Surface] = []
    # Planner output, keyed by surface id.
    plans: list[TestPlan] = []
    # Hypothesis tracking — testable claims the agent intends to prove/disprove.
    hypotheses: list[Hypothesis] = []
    # Coverage frontier — what attack categories have been tried per surface.
    coverage: list[CoverageEntry] = []

    # O(1) duplicate check for surfaces — private, not serialised.
    _surface_keys: dict = PrivateAttr(default_factory=dict)  # key → Surface

    # O(1) duplicate check for open_ports — private, not serialised.
    _port_keys: set[str] = PrivateAttr(default_factory=set)
    # auth-attempt dedup: key → last result. Private (key embeds raw secret).
    _auth_keys: dict = PrivateAttr(default_factory=dict)
    # Per-finding normalized title cache for find_duplicate — private, not serialised.
    _norm_cache: dict = PrivateAttr(default_factory=dict)  # id → (norm_str, frozenset)

    # ── cross-agent progress tracking (pivot / reuse / grind nudges) ──────────
    # These persist across agent runs (private, not serialised) so thrash spread
    # over several runs — e.g. 100+ no-progress decrypt scripts over five rce runs —
    # is caught, where a per-run counter resets each agent and misses it.
    _scripts_since_progress: int = PrivateAttr(default=0)   # run_scripts since last banked result
    _grind_nudged_at: int = PrivateAttr(default=0)          # script count at last grind nudge
    _eng_script_calls: int = PrivateAttr(default=0)         # cumulative run_script calls
    _eng_listscripts_used: bool = PrivateAttr(default=False)
    _eng_reuse_nudged: bool = PrivateAttr(default=False)

    def note_script_call(self) -> None:
        """A run_script ran — counts toward reuse and no-progress (grind) tracking."""
        self._eng_script_calls += 1
        self._scripts_since_progress += 1

    def note_listscripts(self) -> None:
        self._eng_listscripts_used = True

    def note_progress(self) -> None:
        """A finding/credential/flag was banked — reset the no-progress streak."""
        self._scripts_since_progress = 0
        self._grind_nudged_at = 0

    def grind_nudge_due(self, threshold: int) -> int:
        """No-progress 'grind' check: many scripts run without banking any result.
        Returns the running no-progress count when a nudge is due (re-arming the
        next one), else 0."""
        if threshold and self._scripts_since_progress >= self._grind_nudged_at + threshold:
            self._grind_nudged_at = self._scripts_since_progress
            return self._scripts_since_progress
        return 0

    def reuse_nudge_due(self, threshold: int) -> int:
        """Heavy run_script use without ever consulting list_scripts. Fires once."""
        if (threshold and not self._eng_reuse_nudged
                and self._eng_script_calls >= threshold and not self._eng_listscripts_used):
            self._eng_reuse_nudged = True
            return self._eng_script_calls
        return 0

    # ── foothold-banking nudge ────────────────────────────────────────────────
    # Code execution proven but never recorded is the costliest miss: the foothold
    # is the headline finding and everything builds on it, yet a run can burn the
    # whole turn budget exploring without ever calling annotate_finding for it.
    _exec_confirmed: bool = PrivateAttr(default=False)   # exec observed this engagement
    _foothold_banked: bool = PrivateAttr(default=False)  # a verified finding banked since
    _turns_since_exec: int = PrivateAttr(default=0)
    _foothold_nudged: bool = PrivateAttr(default=False)

    def exec_confirmed(self) -> bool:
        return self._exec_confirmed

    def note_exec_confirmed(self) -> None:
        """Code execution observed (id/whoami readback, caught shell, shell_exec).
        Idempotent — snapshots loot counts so post-exec progress can be detected."""
        if not self._exec_confirmed:
            self._exec_confirmed = True
            self._foothold_banked = False
            self._turns_since_exec = 0
            self._creds_at_exec = len(self.identities)
            self._flags_at_exec = len(self.flags)

    def note_foothold_banked(self) -> None:
        """A verified finding was annotated after exec was confirmed — the foothold
        is on the record. Clears the banking nudge."""
        if self._exec_confirmed:
            self._foothold_banked = True

    def foothold_bank_due(self, threshold: int) -> int:
        """Tick once per turn. Returns turns-since-exec when a nudge is due (exec
        confirmed, no verified finding banked since, threshold reached), else 0.
        Fires once — banking the foothold is a single specific action, not a streak."""
        if not (threshold and self._exec_confirmed and not self._foothold_banked):
            return 0
        self._turns_since_exec += 1
        if self._turns_since_exec >= threshold and not self._foothold_nudged:
            self._foothold_nudged = True
            return self._turns_since_exec
        return 0

    # ── capitalize-on-exec nudge ────────────────────────────────────────────────
    # Exec proven but no value pulled from it. The failure cuts both ways: a run can
    # re-grind one-shot exec reading files one at a time, OR bolt straight for a stable
    # channel/persistence and break a working exploit chasing a shell — both end with
    # nothing banked. So the nudge pushes EXTRACTING VALUE (flag, creds, sudo -l,
    # privesc), satisfied by any loot OR a stable channel. Re-fires; this is a streak.
    _shell_confirmed: bool = PrivateAttr(default=False)        # drove a cmd through a live shell
    _persistence_recorded: bool = PrivateAttr(default=False)   # record_persistence called
    _creds_at_exec: int = PrivateAttr(default=0)
    _flags_at_exec: int = PrivateAttr(default=0)
    _turns_since_exec_stab: int = PrivateAttr(default=0)
    _capitalize_nudges: int = PrivateAttr(default=0)

    def note_shell_confirmed(self) -> None:
        """A command was driven through a live shell session — a stable channel exists."""
        self._shell_confirmed = True

    def note_persistence_recorded(self) -> None:
        """A durable foothold (key/webshell/user/cron) was planted and recorded."""
        self._persistence_recorded = True

    def capitalized(self) -> bool:
        """Value has been pulled from the exec: a stable channel, planted persistence,
        or looted creds/flags. (Annotating the RCE finding alone doesn't count.)"""
        return (self._shell_confirmed or self._persistence_recorded
                or len(self.identities) > self._creds_at_exec
                or len(self.flags) > self._flags_at_exec)

    def capitalize_due(self, threshold: int, repeat_every: int = 0) -> int:
        """Tick once per turn. Returns turns-since-exec when the nudge is due (exec
        confirmed, nothing extracted yet, threshold reached), else 0. Re-fires every
        `repeat_every` turns after the first while nothing has been extracted."""
        if not (threshold and self._exec_confirmed and not self.capitalized()):
            return 0
        self._turns_since_exec_stab += 1
        n = self._turns_since_exec_stab
        if n < threshold:
            return 0
        if self._capitalize_nudges == 0:
            self._capitalize_nudges += 1
            return n
        if repeat_every and (n - threshold) % repeat_every == 0:
            self._capitalize_nudges += 1
            return n
        return 0

    def model_post_init(self, __context) -> None:
        if not self.scope_targets:
            self.scope_targets = [self.target]
        # Rebuild the private surface index (e.g. after load from disk)
        for s in self.surfaces:
            self._surface_keys[s.key()] = s
        # Rebuild auth-attempt dedup keys (raw secret not stored, so keep masked key)
        for a in self.auth_attempts:
            self._auth_keys[self._auth_key(a.service, a.host, a.port, a.username,
                                           a.secret_masked)] = a.result

    # ── parallel fork / merge (snapshot + serial merge) ─────────────────────────

    @staticmethod
    def _port_key(p: dict) -> str:
        return f"{p.get('host', '')}:{p.get('port')}/{p.get('protocol', 'tcp')}"

    def fork(self) -> "EngagementState":
        """An isolated deep copy a parallel worker can mutate freely without locks.

        Each worker reads/writes its own fork; the driver folds the deltas back
        with merge_from() on a single thread after the workers join — the same
        snapshot-read / serial-merge discipline as the JobManager. model_copy does
        NOT run model_post_init, so the derived private indexes are rebuilt here,
        and the engagement-level nudge counters are carried across so progress
        tracking survives the fork.
        """
        clone = self.model_copy(deep=True)
        clone._surface_keys = {s.key(): s for s in clone.surfaces}
        clone._port_keys = {self._port_key(p) for p in clone.recon.open_ports}
        clone._auth_keys = {
            self._auth_key(a.service, a.host, a.port, a.username, a.secret_masked): a.result
            for a in clone.auth_attempts
        }
        clone._norm_cache = {}
        clone._scripts_since_progress = self._scripts_since_progress
        clone._grind_nudged_at = self._grind_nudged_at
        clone._eng_script_calls = self._eng_script_calls
        clone._eng_listscripts_used = self._eng_listscripts_used
        clone._eng_reuse_nudged = self._eng_reuse_nudged
        clone._exec_confirmed = self._exec_confirmed
        clone._foothold_banked = self._foothold_banked
        clone._turns_since_exec = self._turns_since_exec
        clone._foothold_nudged = self._foothold_nudged
        clone._shell_confirmed = self._shell_confirmed
        clone._persistence_recorded = self._persistence_recorded
        clone._creds_at_exec = self._creds_at_exec
        clone._flags_at_exec = self._flags_at_exec
        clone._turns_since_exec_stab = self._turns_since_exec_stab
        clone._capitalize_nudges = self._capitalize_nudges
        return clone

    def merge_marks(self) -> dict:
        """Lengths/counters captured at fork time so merge_from can tell a worker's
        additions to append-only collections apart from the snapshot it started with."""
        return {
            "tool_log": len(self.tool_log),
            "persistence": len(self.persistence),
            "operational_facts": len(self.operational_facts),
            "achievements": len(self.achievements),
            "handoffs": len(self.handoffs),
            "_eng_script_calls": self._eng_script_calls,
            "_scripts_since_progress": self._scripts_since_progress,
        }

    def merge_from(self, other: "EngagementState", marks: dict,
                   owned_surface_ids=None) -> None:
        """Fold a worker fork's additions back into this (canonical) state.

        Content-deduped collections are replayed through the existing add_*
        methods, so re-applying the snapshot portion is an idempotent no-op and
        only genuinely new items land. Append-only collections (tool_log,
        persistence, handoffs) are extended past their fork-time length. Surface
        *progress* (cycles/status) is synced only for the surfaces this worker
        OWNED — so a worker that forked the whole board can't roll back a sibling's
        progress on a surface it never touched. First worker to conclude wins.
        """
        owned = set(owned_surface_ids or [])

        # recon
        for p in other.recon.open_ports:
            k = self._port_key(p)
            if k not in self._port_keys:
                self._port_keys.add(k)
                self.recon.open_ports.append(dict(p))
        for g in other.recon.groups:
            if g not in self.recon.groups:
                self.recon.groups.append(g)
        for sh in other.recon.shares:
            if sh not in self.recon.shares:
                self.recon.shares.append(sh)
        for ip, v in other.recon.os_info.items():
            self.recon.os_info.setdefault(ip, v)
        for ip, v in other.recon.host_names.items():
            self.recon.host_names.setdefault(ip, v)

        # services (upsert by host/port/vhost)
        for svc in other.services:
            self.annotate_service(
                host=svc.get("host", ""), port=svc.get("port"),
                service=svc.get("service", ""), app=svc.get("app", ""),
                version=svc.get("version", ""), tech=svc.get("tech", ""),
                os=svc.get("os", ""), vhost=svc.get("vhost", ""),
                bind=svc.get("bind", ""),
                source_agent=svc.get("source_agent", ""))

        # identities / flags (content-deduped)
        for ident in other.identities:
            merged = self.add_identity(
                username=ident.username, realm=ident.realm, service=ident.service,
                secret=ident.secret, secret_hash=ident.secret_hash,
                secret_type=ident.secret_type, secret_format=ident.secret_format,
                port=ident.port, source_agent=ident.source_agent,
                verified=ident.verified, notes=ident.notes)
            if merged is not None:
                for loc in ident.locations:
                    if loc and loc not in merged.locations:
                        merged.locations.append(loc)
        for f in other.flags:
            self.add_flag(f.value, location=f.location,
                          source_agent=f.source_agent, verified=f.verified)

        # auth ledger (masked-key deduped — raw secret isn't carried on the model)
        for a in other.auth_attempts:
            k = self._auth_key(a.service, a.host, a.port, a.username, a.secret_masked)
            if k not in self._auth_keys:
                self.auth_attempts.append(a.model_copy(deep=True))
            self._auth_keys[k] = a.result

        # ad-hoc script library + scan cache
        for sc in other.scripts:
            self.add_script(sc.get("purpose", ""), sc.get("path", ""), sc.get("language", ""))
        for k, v in other.scan_cache.items():
            self.scan_cache.setdefault(k, v)

        # legacy followup queue (queue_followup) — dedup-carried for the driver to
        # absorb into surfaces after the batch
        for fu in other.followup_queue:
            self.request_followup(fu.get("agent_name", ""), fu.get("target", ""),
                                  fu.get("context", ""))

        # surfaces: always add newly-discovered ones; sync progress only for owned
        for s in other.surfaces:
            existing = self._surface_keys.get(s.key())
            if existing is None:
                self._surface_keys[s.key()] = s
                self.surfaces.append(s)
            elif s.id in owned:
                existing.status = s.status
                existing.cycles = s.cycles
                if s.fingerprint and not existing.fingerprint:
                    existing.fingerprint = s.fingerprint
                if s.notes:
                    existing.notes = s.notes

        # plans (replace per surface)
        for p in other.plans:
            self.plans = [pp for pp in self.plans if pp.surface_id != p.surface_id]
            self.plans.append(p)

        # append-only collections — extend past the fork-time length
        self.tool_log.extend(other.tool_log[marks.get("tool_log", 0):])
        self.persistence.extend(other.persistence[marks.get("persistence", 0):])
        # Operational facts a worker pinned — replay through record_fact so the canonical
        # state's dedup/supersede/cap apply (not a blind extend that could dupe or overflow).
        for f in other.operational_facts[marks.get("operational_facts", 0):]:
            self.record_fact(f.kind, f.statement, f.evidence, f.scope)
        for a in other.achievements[marks.get("achievements", 0):]:
            self.add_achievement(a.capability, a.description, a.scope,
                                a.finding_ids, a.surface_id, a.agent)
        self.handoffs.extend(other.handoffs[marks.get("handoffs", 0):])
        if len(self.handoffs) > self._HANDOFF_KEEP:
            self.handoffs = self.handoffs[-self._HANDOFF_KEEP:]

        # nudge counters — fold in this worker's deltas
        self._eng_script_calls += max(0, other._eng_script_calls - marks.get("_eng_script_calls", 0))
        delta_sp = other._scripts_since_progress - marks.get("_scripts_since_progress", 0)
        if delta_sp > 0:
            self._scripts_since_progress += delta_sp
        if other._eng_listscripts_used:
            self._eng_listscripts_used = True
        # exec confirmation is sticky across workers; banking clears the nudge
        if other._exec_confirmed:
            self.note_exec_confirmed()
        if other._foothold_banked:
            self._foothold_banked = True
        # stabilization is sticky too — a shell/persistence on any worker capitalizes
        if other._shell_confirmed:
            self._shell_confirmed = True
        if other._persistence_recorded:
            self._persistence_recorded = True

        # objective — first worker to conclude wins
        if other.concluded and not self.concluded:
            self.concluded = other.concluded

    # ── scope ─────────────────────────────────────────────────────────────────

    def add_scope(self, target: str) -> None:
        t = target.strip()
        if t and t not in self.scope_targets:
            self.scope_targets.append(t)
        # If it was previously excluded, lifting it back in clears the exclusion.
        self.out_of_scope = [o for o in self.out_of_scope if o.strip() != t]

    def remove_scope(self, target: str) -> bool:
        """Take a host/IP/CIDR out of scope. Drops it from scope_targets AND adds
        it to out_of_scope — the latter is what actually excludes it, since the
        target might still match an in-scope CIDR or be a vhost tied to an
        in-scope IP. out_of_scope always wins in in_scope(). Returns True if the
        target was in scope before this call."""
        t = target.strip()
        if not t:
            return False
        was_in = self.in_scope(t)
        self.scope_targets = [s for s in self.scope_targets if s.strip() != t]
        # Drop any auto-tied vhost mapping so it can't re-enter scope via the IP.
        self.recon.host_names = {
            ip: name for ip, name in self.recon.host_names.items()
            if ip != t and name != t
        }
        if t not in self.out_of_scope:
            self.out_of_scope.append(t)
        self.recon.open_ports = [
            p for p in self.recon.open_ports if p.get("host", "") != t
        ]
        for s in self.surfaces:
            if s.host == t and s.status != "exhausted":
                s.status = "exhausted"
        return was_in

    def annotate_service(self, host: str, port=None, service: str = "", app: str = "",
                         version: str = "", tech: str = "", os: str = "",
                         hostname: str = "", vhost: str = "", bind: str = "",
                         source_agent: str = "") -> dict:
        """Record/refine the agent's structured understanding of a service. Upgrades
        the existing entry for the same (host, port, vhost) — only non-empty fields
        overwrite. hostname = the machine's DNS/LDAP identity; vhost = a website (HTTP
        Host header) served on this IP:port; bind = network reachability ('loopback' for
        a service bound to the host's 127.0.0.1, reachable only via a pivot)."""
        host = (host or "").strip()
        vhost = _extract_host(vhost or "")
        # OS is host-level — also feed os_info so it shows on every row for the host.
        if os and host and host not in self.recon.os_info:
            self.recon.os_info[host] = os
        if hostname and host:
            self._register_host_identity(host, hostname)
        if vhost and host:
            self._register_web_vhost(host, vhost)
        existing = next((s for s in self.services
                         if s.get("host") == host and s.get("port") == port
                         and (s.get("vhost", "") or "") == vhost), None)
        if existing is None:
            existing = {"host": host, "port": port, "vhost": vhost, "bind": "", "service": "",
                        "app": "", "version": "", "tech": "", "os": "", "source_agent": source_agent}
            self.services.append(existing)
        for k, v in (("service", service), ("app", app), ("version", version),
                     ("tech", tech), ("os", os), ("bind", bind)):
            if v:
                existing[k] = v
        return existing

    def _register_host_identity(self, ip: str, name: str) -> None:
        """Tie the machine's DNS/LDAP hostname to an IP (PTR, resolved A record, LDAP
        dNSHostName). In scope by IP → the name is in scope too. Fills the one Hostname
        slot for the IP."""
        host = _extract_host(name or "")
        ip = (ip or "").strip()
        if not host or not ip or host == ip:
            return
        try:
            ipaddress.ip_address(host)
            return                       # a bare IP is not a name
        except ValueError:
            pass
        self.recon.host_names.setdefault(ip, host)
        if self.in_scope(ip) and not self._matches_any(host, None, self.out_of_scope):
            self.add_scope(host)

    def _register_web_vhost(self, ip: str, vhost: str) -> None:
        """A web vhost (HTTP Host header) served on this IP. Auto-scoped like the host's
        other names, but NOT the machine identity — it never fills the Hostname slot."""
        host = _extract_host(vhost or "")
        ip = (ip or "").strip()
        if not host or not ip or host == ip:
            return
        try:
            ipaddress.ip_address(host)
            return                       # a bare IP is not a vhost
        except ValueError:
            pass
        if self.in_scope(ip) and not self._matches_any(host, None, self.out_of_scope):
            self.add_scope(host)

    def _matches_any(self, host: str, host_ip, entries: list[str]) -> bool:
        for entry in entries:
            scope_host = _extract_host(entry)
            if host == scope_host:
                return True
            if host_ip is not None and "/" in scope_host:
                try:
                    if host_ip in ipaddress.ip_network(scope_host, strict=False):
                        return True
                except ValueError:
                    pass
            if host_ip is None and "/" not in scope_host and host.endswith("." + scope_host):
                return True
        return False

    def in_scope(self, target: str) -> bool:
        """True if target is within approved scope and not explicitly excluded.

        A scope entry matches when the target host is identical, is a
        subdomain of a domain entry, or is an IP inside a CIDR entry.
        Comparison is on the host part only — URLs and host:port collapse
        to their hostname. Explicit out-of-scope entries always win.
        """
        host = _extract_host(target)
        if not host:
            return False

        try:
            host_ip = ipaddress.ip_address(host)
        except ValueError:
            host_ip = None

        if self.out_of_scope and self._matches_any(host, host_ip, self.out_of_scope):
            return False

        if self._matches_any(host, host_ip, self.scope_targets):
            return True

        # A hostname recon has tied to an in-scope IP (vhost / resolved name /
        # redirect target) is in scope — the target's vhosts are the target.
        if host_ip is None:
            for ip, name in self.recon.host_names.items():
                if (name or "").lower() == host:
                    try:
                        ip_obj = ipaddress.ip_address(ip)
                    except ValueError:
                        ip_obj = None
                    if self._matches_any(ip.lower(), ip_obj, self.scope_targets):
                        return True
        return False

    # ── surfaces & exhaustion ──────────────────────────────────────────────────

    def add_surface(self, host: str, service: str = "", port=None,
                    component: str = "", origin: str = "initial",
                    notes: str = "", fingerprint: str = "",
                    parent_id: str = "", derived_from: str = "") -> Surface | None:
        """Register an attack surface. Returns the Surface, or None if the host
        is out of scope. Idempotent on (host, port, service, component)."""
        if not self.in_scope(host):
            return None
        s = Surface(host=host, service=service, port=port, component=component,
                    origin=origin, notes=notes, fingerprint=fingerprint,
                    parent_id=parent_id, derived_from=derived_from,
                    label=self._surface_label(host, service, port, component))
        existing = self._surface_keys.get(s.key())
        if existing:
            # Backfill a fingerprint discovered on a later (service-id) pass.
            if fingerprint and not existing.fingerprint:
                existing.fingerprint = fingerprint
            return existing
        self._surface_keys[s.key()] = s
        self.surfaces.append(s)
        return s

    @staticmethod
    def _surface_label(host: str, service: str, port, component: str) -> str:
        base = host
        if service in ("http", "https") and port:
            base = f"{service}://{host}:{port}"
        elif port:
            base = f"{host}:{port}"
        if service and service not in base:
            base += f" ({service})"
        if component:
            base += f" {component}"
        return base

    def derive_surfaces_from_recon(self, origin: str = "initial") -> list[Surface]:
        """Create one surface per discovered open port, then fold a domain
        controller's identity ports into a single consolidated AD surface.
        Returns newly added surfaces."""
        added: list[Surface] = []
        for p in self.recon.open_ports:
            host = p.get("host", "")
            if not host:
                continue
            before = len(self._surface_keys)
            s = self.add_surface(host, service=p.get("service", ""),
                                 port=p.get("port"), origin=origin,
                                 fingerprint=(p.get("version") or "").strip())
            if s is not None and len(self._surface_keys) > before:
                added.append(s)
        added += self._consolidate_dc_surfaces(origin)
        return added

    def is_domain_controller(self, host: str) -> bool:
        svcs = {(p.get("service") or "").lower()
                for p in self.recon.open_ports if p.get("host") == host}
        return _is_dc(svcs)

    def _consolidate_dc_surfaces(self, origin: str = "initial") -> list[Surface]:
        """On a DC, fold the AD identity-port surfaces (Kerberos/LDAP/GC) into one
        'Domain Controller' surface owned by the active-directory agent, so AD
        competes as a single high-value target instead of several buried ports.
        SMB keeps its own surface. Idempotent — safe to call on every re-derive."""
        added: list[Surface] = []
        host_svcs: dict[str, set] = {}
        for p in self.recon.open_ports:
            h = p.get("host", "")
            if h:
                host_svcs.setdefault(h, set()).add((p.get("service") or "").lower())
        for host, svcs in host_svcs.items():
            if not _is_dc(svcs):
                continue
            # Fold only un-worked identity surfaces, so a mid-engagement re-derive
            # never yanks a surface that is already being cycled.
            for s in self.surfaces:
                if (s.host == host and (s.service or "").lower() in _AD_IDENTITY_SERVICES
                        and s.status == "pending" and s.cycles == 0):
                    s.status = "folded"
            before = len(self._surface_keys)
            cs = self.add_surface(host, service="active-directory",
                                  component="Domain Controller", origin=origin)
            if cs is not None and len(self._surface_keys) > before:
                added.append(cs)
        return added

    def eligible_surfaces(self, max_cycles_per_surface: int | None = None) -> list[Surface]:
        """Surfaces still open for work — not exhausted and under the per-surface
        cycle cap (over-cap ones are marked exhausted here). The cap is a hard rail
        applied regardless of who picks among the survivors."""
        out: list[Surface] = []
        for s in self.surfaces:
            if s.status in ("exhausted", "folded"):   # folded = represented by the consolidated AD surface
                continue
            if max_cycles_per_surface and s.cycles >= max_cycles_per_surface:
                s.status = "exhausted"
                continue
            out.append(s)
        return out

    def next_surface(self, max_cycles_per_surface: int | None = None,
                     findings: list | None = None) -> Surface | None:
        """Heuristic pick (the fallback): highest `surface_priority` among the
        eligible surfaces, or None if all are exhausted. Value-ordered, not the
        port order surfaces were discovered in."""
        candidates = self.eligible_surfaces(max_cycles_per_surface)
        if not candidates:
            return None
        # Highest priority first; ties broken by original discovery order (stable).
        return max(candidates, key=lambda s: surface_priority(s, findings))

    def get_plan_for(self, surface_id: str) -> TestPlan | None:
        return next((p for p in self.plans if p.surface_id == surface_id), None)

    def record_plan(self, surface_id: str, items: list[dict],
                    created_by: str = "", notes: str = "") -> TestPlan:
        """Store (or replace) the test plan for a surface."""
        from core.models import TestPlan, TestPlanItem
        surface = next((s for s in self.surfaces if s.id == surface_id), None)
        plan = TestPlan(
            surface_id=surface_id,
            surface_label=surface.label if surface else "",
            created_by=created_by,
            notes=notes,
            items=[TestPlanItem(
                action=i.get("action", ""),
                rationale=i.get("rationale", ""),
                technique=i.get("technique", ""),
            ) for i in items if i.get("action")],
        )
        # Replace any existing plan for this surface
        self.plans = [p for p in self.plans if p.surface_id != surface_id]
        self.plans.append(plan)
        return plan

    _FACT_CAP = 8            # confirmed facts rendered/kept (single-box CTF)
    _FACT_INVAL_KEEP = 2     # recent corrections shown so the next run sees the flip

    def record_fact(self, kind: str, statement: str, evidence: str = "",
                    scope: str = "", supersedes: str = "") -> OperationalFact:
        """Pin a confirmed operational fact. Same statement+scope refreshes in place
        (no dupes); `supersedes` retires a prior fact the correction replaces. Capped so
        the block stays a few lines — it must REPLACE re-derivation, not add to context."""
        norm = " ".join((statement or "").lower().split())
        if supersedes:
            for f in self.operational_facts:
                if f.id == supersedes:
                    f.status = "invalidated"
        # Dedup: refresh an existing confirmed fact rather than stack a copy.
        for f in self.operational_facts:
            if (f.status == "confirmed" and f.scope == scope
                    and " ".join(f.statement.lower().split()) == norm):
                if evidence:
                    f.evidence = evidence
                f.timestamp = now_local()
                return f
        fact = OperationalFact(kind=kind, statement=statement,
                               evidence=evidence, scope=scope)
        self.operational_facts.append(fact)
        self._evict_facts()
        return fact

    def update_fact(self, fact_id: str, statement: str = "",
                    evidence: str = "", scope: str = "",
                    kind: str = "") -> OperationalFact | None:
        """Update an existing fact in place. Only supplied fields are changed."""
        for f in self.operational_facts:
            if f.id == fact_id:
                if statement:
                    f.statement = statement
                if evidence:
                    f.evidence = evidence
                if scope:
                    f.scope = scope
                if kind:
                    f.kind = kind
                f.timestamp = now_local()
                return f
        return None

    def retract_fact(self, fact_id: str, reason: str = "") -> OperationalFact | None:
        """Mark a fact as disproven with the counter-evidence."""
        for f in self.operational_facts:
            if f.id == fact_id:
                f.status = "disproven"
                if reason:
                    f.evidence = f"DISPROVEN: {reason}"
                f.timestamp = now_local()
                return f
        return None

    def _evict_facts(self) -> None:
        """Keep at most _FACT_CAP confirmed (oldest out first) and the most recent
        _FACT_INVAL_KEEP invalidated — bounded by construction."""
        confirmed = [f for f in self.operational_facts if f.status in ("confirmed", "active")]
        inval     = [f for f in self.operational_facts if f.status in ("invalidated", "superseded", "disproven")]
        confirmed = confirmed[-self._FACT_CAP:]
        inval     = inval[-self._FACT_INVAL_KEEP:]
        keep = {id(f) for f in confirmed} | {id(f) for f in inval}
        self.operational_facts = [f for f in self.operational_facts if id(f) in keep]

    # ── Hypothesis tracking (#56) ───────────────────────────────────────────
    _HYPOTHESIS_CAP: ClassVar[int] = 20

    def record_hypothesis(self, claim: str, basis: str = "",
                          surface_id: str = "") -> Hypothesis:
        """Record a testable hypothesis. Deduplicates on normalized claim."""
        norm = " ".join(claim.lower().split())
        for h in self.hypotheses:
            if h.status == "open" and " ".join(h.claim.lower().split()) == norm:
                if basis:
                    h.basis = basis
                return h
        hyp = Hypothesis(claim=claim, basis=basis, surface_id=surface_id)
        self.hypotheses.append(hyp)
        if len(self.hypotheses) > self._HYPOTHESIS_CAP:
            closed = [h for h in self.hypotheses if h.status != "open"]
            if closed:
                self.hypotheses.remove(closed[0])
        return hyp

    def resolve_hypothesis(self, hyp_id: str, status: str,
                           outcome: str = "", finding_id: str = "") -> Hypothesis | None:
        """Close a hypothesis as confirmed, disproven, or superseded."""
        for h in self.hypotheses:
            if h.id == hyp_id:
                h.status = status
                if outcome:
                    h.outcome = outcome
                if finding_id:
                    h.finding_id = finding_id
                h.timestamp = now_local()
                return h
        return None

    # ── Coverage frontier (#58) ───────────────────────────────────────────
    _COVERAGE_CAP: ClassVar[int] = 100

    def record_coverage(self, surface_id: str, category: str,
                        tool: str = "", result: str = "attempted",
                        detail: str = "") -> CoverageEntry:
        """Track an attack category attempted against a surface."""
        for c in self.coverage:
            if c.surface_id == surface_id and c.category == category and c.tool == tool:
                if result:
                    c.result = result
                if detail:
                    c.detail = detail
                c.timestamp = now_local()
                return c
        entry = CoverageEntry(surface_id=surface_id, category=category,
                              tool=tool, result=result, detail=detail)
        self.coverage.append(entry)
        if len(self.coverage) > self._COVERAGE_CAP:
            self.coverage = self.coverage[-self._COVERAGE_CAP:]
        return entry

    def surface_coverage_summary(self, surface_id: str) -> dict[str, str]:
        """Return {category: best_result} for a surface."""
        result: dict[str, str] = {}
        for c in self.coverage:
            if c.surface_id == surface_id:
                prev = result.get(c.category, "")
                if c.result == "found" or not prev:
                    result[c.category] = c.result
        return result

    def add_achievement(self, capability: str, description: str, scope: str = "",
                        finding_ids: list | None = None, surface_id: str = "",
                        agent: str = "") -> Achievement:
        """Record a proven capability. Deduplicates on (capability, scope)."""
        norm_cap = (capability or "").strip().lower()
        norm_scope = (scope or "").strip().lower()
        for a in self.achievements:
            if a.capability.lower() == norm_cap and a.scope.lower() == norm_scope:
                if description:
                    a.description = description
                for fid in (finding_ids or []):
                    if fid not in a.finding_ids:
                        a.finding_ids.append(fid)
                return a
        ach = Achievement(capability=capability, description=description,
                          scope=scope, finding_ids=finding_ids or [],
                          surface_id=surface_id, agent=agent)
        self.achievements.append(ach)
        return ach

    def intel_signature(self, findings: list | None = None) -> tuple:
        """A coarse fingerprint of accumulated intel. If this is unchanged after a
        full cycle, the surface produced nothing new and is exhausted.

        Pass the running findings list so newly annotated or newly verified
        findings also count as progress.
        """
        f_total = len(findings) if findings else 0
        f_verified = sum(1 for f in findings if getattr(f, "verified", False)) if findings else 0
        return (
            len(self.recon.open_ports),
            len(self.identities),
            len(self.recon.groups),
            len(self.recon.shares),
            len(self.services),
            sum(1 for i in self.identities if i.secret or i.secret_hash),
            sum(1 for i in self.identities if i.verified),
            len(self.surfaces),
            f_total,
            f_verified,
        )

    # ── cache ─────────────────────────────────────────────────────────────────

    def is_cacheable(self, tool_name: str) -> bool:
        return tool_name not in _NO_CACHE

    def cache_key(self, tool_name: str, inputs: dict) -> str:
        raw = f"{tool_name}:{json.dumps(inputs, sort_keys=True)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def check_cache(self, tool_name: str, inputs: dict) -> dict | None:
        if not self.is_cacheable(tool_name):
            return None
        return self.scan_cache.get(self.cache_key(tool_name, inputs))

    def store_cache(self, tool_name: str, inputs: dict, result: dict, summary: str):
        if not self.is_cacheable(tool_name):
            return
        key = self.cache_key(tool_name, inputs)
        # Store the full result — later agents hitting the cache get the same
        # detail the original caller received, not an 800-char stub.
        self.scan_cache[key] = {
            "summary": summary,
            "result": result,
        }

    # ── tool log ──────────────────────────────────────────────────────────────

    def log_tool(self, agent: str, tool_name: str, command: str | None,
                 summary: str, result: dict):
        self.tool_log.append(ToolLogEntry(
            agent=agent,
            tool_name=tool_name,
            command=command,
            summary=summary,
            truncated_output=_clean_output_snippet(result) if result else "",
        ))

    # ── identities ────────────────────────────────────────────────────────────

    def add_identity(self, username: str | None = None, realm: str = "",
                     service: str = "", secret: str = "", secret_hash: str = "",
                     secret_type: str = "", secret_format: str = "",
                     port: int | None = None, location: str = "",
                     source_agent: str = "", verified: bool = False,
                     notes: str = "") -> "Identity | None":
        """Record or update an identity. Dedup on (username, realm, service) when
        username is present; orphan records (no username) are always new entries."""
        username = (username or "").strip() or None
        realm = (realm or "").strip()
        service = (service or "").strip()
        secret = (secret or "").strip()
        secret_hash = (secret_hash or "").strip()

        if not username and not secret and not secret_hash:
            return None

        # Dedup: match on (username, realm, service) when username is present
        if username:
            realm_lower = realm.lower()
            svc_lower = service.lower()
            for existing in self.identities:
                if (existing.username == username
                        and (existing.realm or "").lower() == realm_lower
                        and (existing.service or "").lower() == svc_lower):
                    # Backfill fields that the existing record lacks
                    if secret and not existing.secret:
                        existing.secret = secret
                        existing.secret_masked = mask_secret(secret)
                        if existing.secret_type == "hash":
                            existing.secret_type = "password"
                    if secret_hash and not existing.secret_hash:
                        existing.secret_hash = secret_hash
                    if secret_type and not existing.secret_type:
                        existing.secret_type = secret_type
                    if secret_format and not existing.secret_format:
                        existing.secret_format = secret_format
                    if verified:
                        existing.verified = True
                    if location and location not in existing.locations:
                        existing.locations.append(location)
                    if port and not existing.port:
                        existing.port = port
                    if notes and not existing.notes:
                        existing.notes = notes
                    if source_agent and not existing.source_agent:
                        existing.source_agent = source_agent
                    return existing

        # Attribution: a NAMED identity whose secret matches an existing
        # USERNAMELESS record — tie the orphan secret to a real user.
        if username and (secret or secret_hash):
            match_val = secret or secret_hash
            for existing in self.identities:
                if not existing.username and (
                        (existing.secret and existing.secret == match_val)
                        or (existing.secret_hash and existing.secret_hash == match_val)):
                    existing.username = username
                    if realm and not existing.realm:
                        existing.realm = realm
                    if service and not existing.service:
                        existing.service = service
                    existing.verified = existing.verified or verified
                    if location and location not in existing.locations:
                        existing.locations.append(location)
                    if secret_format and not existing.secret_format:
                        existing.secret_format = secret_format
                    if notes and not existing.notes:
                        existing.notes = notes
                    if source_agent and not existing.source_agent:
                        existing.source_agent = source_agent
                    return existing

        display_secret = secret or secret_hash
        ident = Identity(
            username=username, realm=realm, service=service,
            secret=secret, secret_hash=secret_hash,
            secret_masked=mask_secret(display_secret) if display_secret else "",
            secret_format=secret_format, secret_type=secret_type or ("password" if secret else ("hash" if secret_hash else "")),
            locations=[location] if location else [],
            port=port, source_agent=source_agent, verified=verified, notes=notes,
        )
        self.identities.append(ident)
        return ident

    # Backward-compat shim — calls from old code path land here
    def add_credential(self, cred_type: str = "password", secret: str = "",
                       source_agent: str = "", username: str | None = None,
                       service: str = "", port: int | None = None,
                       secret_format: str = "", location: str = "",
                       verified: bool = False) -> "Identity | None":
        secret_hash = ""
        secret_val = secret
        if cred_type == "hash":
            secret_hash = secret
            secret_val = ""
        return self.add_identity(
            username=username, service=service, secret=secret_val,
            secret_hash=secret_hash, secret_type=cred_type,
            secret_format=secret_format, port=port, location=location,
            source_agent=source_agent, verified=verified,
        )

    def merge_identity(self, source_id: str, target_id: str) -> dict:
        """Atomically merge source identity into target — copy secret/location/metadata,
        delete source. Returns status dict for the tool response."""
        source = next((i for i in self.identities if i.id == source_id), None)
        target = next((i for i in self.identities if i.id == target_id), None)
        if not source:
            return {"merged": False, "error": f"Source identity {source_id} not found"}
        if not target:
            return {"merged": False, "error": f"Target identity {target_id} not found"}
        if source.id == target.id:
            return {"merged": False, "error": "Cannot merge an identity into itself"}

        # Backfill target from source: target's existing values win
        if source.username and not target.username:
            target.username = source.username
        if source.realm and not target.realm:
            target.realm = source.realm
        if source.service and not target.service:
            target.service = source.service
        if source.secret and not target.secret:
            target.secret = source.secret
            target.secret_masked = source.secret_masked or mask_secret(source.secret)
        if source.secret_hash and not target.secret_hash:
            target.secret_hash = source.secret_hash
        if source.secret_type and not target.secret_type:
            target.secret_type = source.secret_type
        if source.secret_format and not target.secret_format:
            target.secret_format = source.secret_format
        if source.verified:
            target.verified = True
        for loc in source.locations:
            if loc and loc not in target.locations:
                target.locations.append(loc)
        if source.port and not target.port:
            target.port = source.port
        if source.notes and not target.notes:
            target.notes = source.notes

        # Delete the source
        self.identities = [i for i in self.identities if i.id != source_id]
        return {"merged": True, "target_id": target.id, "deleted_source_id": source_id}

    def remove_identity(self, index: int) -> "Identity | None":
        """Remove the identity at a 0-based index."""
        if 0 <= index < len(self.identities):
            return self.identities.pop(index)
        return None

    # Backward-compat alias
    remove_credential = remove_identity

    def add_identified_user(self, username: str, service: str = "",
                            host: str = "", notes: str = "",
                            source_agent: str = "") -> "Identity | None":
        """Deprecated shim — routes to add_identity for backward compat."""
        return self.add_identity(
            username=username, service=service, location=f"{service} {host}".strip() if host else "",
            notes=notes, source_agent=source_agent,
        )

    # ── CTF flags ───────────────────────────────────────────────────────────────

    def has_root_flag(self) -> bool:
        """True when a root/admin flag has been captured (or level is unknown on all flags)."""
        if not self.flags:
            return False
        levels = [classify_flag_level(f) for f in self.flags]
        if all(lv == "" for lv in levels):
            return True  # can't determine level — allow conclude
        return any(lv == "root" for lv in levels)

    def add_flag(self, value: str, location: str = "", source_agent: str = "",
                 verified: bool = False, level: str = "") -> "Flag | None":
        value = (value or "").strip()
        if not value:
            return None
        for existing in self.flags:
            if existing.value == value:
                if verified:
                    existing.verified = True
                if location and not existing.location:
                    existing.location = location
                if level and not existing.level:
                    existing.level = level
                return existing
        flag = Flag(value=value, location=location, level=level,
                    source_agent=source_agent, verified=verified)
        self.flags.append(flag)
        return flag

    # ── auth attempts (avoid re-trying the same creds) ──────────────────────────

    @staticmethod
    def _auth_key(service: str, host: str, port, username, secret: str) -> str:
        return f"{(service or '').lower()}|{host}|{port or ''}|{username or ''}|{secret or ''}"

    def record_auth_attempt(self, service: str, host: str, username, secret: str,
                            result: str, port=None, source_agent: str = "") -> None:
        if not host:
            return
        key = self._auth_key(service, host, port, username, secret)
        if key in self._auth_keys:
            self._auth_keys[key] = result
            for a in self.auth_attempts:
                if self._auth_key(a.service, a.host, a.port, a.username, secret) == key:
                    a.result = result
                    return
        self._auth_keys[key] = result
        self.auth_attempts.append(AuthAttempt(
            service=service, host=host, port=port, username=username,
            secret_masked=mask_secret(secret) if secret else "",
            result=result, source_agent=source_agent,
        ))

    def auth_attempted(self, service: str, host: str, username, secret: str,
                       port=None) -> "str | None":
        """Return the prior result for an identical attempt, else None."""
        return self._auth_keys.get(self._auth_key(service, host, port, username, secret))

    # ── persistence (planted footholds → cleanup) ───────────────────────────────

    def add_persistence(self, kind: str, host: str, detail: str = "", cleanup: str = "",
                        os: str = "", source_agent: str = "", before: str = "") -> "PersistenceItem":
        item = PersistenceItem(kind=kind, host=host, detail=detail, before=before,
                               cleanup=cleanup, os=os, source_agent=source_agent)
        self.persistence.append(item)
        return item

    # ── ad-hoc script library (run_script reuse) ────────────────────────────────

    def add_script(self, purpose: str, path: str, language: str = "") -> None:
        """Record an ad-hoc script written via run_script so the agent can list and
        reuse it later instead of re-writing a near-duplicate. Idempotent on path."""
        path = (path or "").strip()
        if not path:
            return
        for s in self.scripts:
            if s.get("path") == path:
                if purpose:
                    s["purpose"] = purpose
                return
        self.scripts.append({
            "purpose": purpose or "", "path": path, "language": language or "",
            "timestamp": now_local().isoformat(),
        })

    # Cap a single handoff so one verbose agent cannot blow up the (uncached,
    # per-turn) context block for everyone after it. ClassVar so Pydantic treats
    # these as constants, not model fields/private attrs.
    _HANDOFF_CAP: ClassVar[int] = 2000
    _HANDOFF_KEEP: ClassVar[int] = 6

    def add_handoff(self, agent: str, summary: str) -> None:
        """Record an agent's close-out note — what it tested, what worked/didn't, and
        the most promising unexplored leads — so the next agent inherits a real picture
        instead of re-deriving it. Kept bounded (last few, each truncated) because this
        rides in the per-turn context block, which is not cache-friendly."""
        summary = (summary or "").strip()
        if not summary:
            return
        if len(summary) > self._HANDOFF_CAP:
            summary = summary[: self._HANDOFF_CAP].rstrip() + " …"
        self.handoffs.append({
            "agent": agent or "",
            "summary": summary,
            "timestamp": now_local().isoformat(),
        })
        # Keep only the most recent few — older context is already reflected in the
        # tool log, findings, and creds.
        if len(self.handoffs) > self._HANDOFF_KEEP:
            self.handoffs = self.handoffs[-self._HANDOFF_KEEP:]

    # ── UI snapshot (for saving/reloading an assessment in the TUI) ─────────────

    @classmethod
    def from_snapshot(cls, snap: dict) -> "EngagementState":
        """Rebuild a review-only state from a state_snapshot() dict — the inverse of
        state_snapshot(). Secrets are NOT recoverable (creds come back masked); this
        is for reporting/review, never re-authentication. Findings and the tool log
        are not in the snapshot and are supplied separately (e.g. from the runs)."""
        s = cls(target=snap.get("target", "") or "")
        s.scope_targets = list(snap.get("scope_targets") or ([s.target] if s.target else []))
        s.out_of_scope  = list(snap.get("out_of_scope") or [])
        # New format: identities list
        for ident in snap.get("identities", []) or []:
            added = s.add_identity(
                username=ident.get("username"), realm=ident.get("realm", ""),
                service=ident.get("service", ""), secret=ident.get("secret", ""),
                secret_hash=ident.get("secret_hash", ""),
                secret_type=ident.get("secret_type", ""),
                secret_format=ident.get("secret_format", ""),
                port=ident.get("port"),
                source_agent=ident.get("source_agent", "loaded"),
                verified=bool(ident.get("verified")), notes=ident.get("notes", ""))
            if added is not None:
                for loc in ident.get("locations", []):
                    if loc and loc not in added.locations:
                        added.locations.append(loc)
                if ident.get("secret_masked"):
                    added.secret_masked = ident["secret_masked"]
        # Old format migration: credentials list → identities
        for c in snap.get("credentials", []) or []:
            secret_val = c.get("secret_masked") or "(masked)"
            secret_hash = ""
            cred_type = c.get("cred_type", "password")
            if cred_type == "hash":
                secret_hash = secret_val
                secret_val = c.get("cleartext", "") or ""
            location = c.get("location", "") or c.get("service", "")
            added = s.add_identity(
                username=c.get("username"), service=c.get("service", ""),
                secret=secret_val, secret_hash=secret_hash,
                secret_type=cred_type, secret_format=c.get("secret_format", ""),
                port=c.get("port"), location=location,
                source_agent=c.get("source_agent", "loaded"),
                verified=bool(c.get("verified")))
            if added is not None:
                if c.get("secret_masked"):
                    added.secret_masked = c["secret_masked"]
                for loc in c.get("used_at", []):
                    if loc and loc not in added.locations:
                        added.locations.append(loc)
        for f in snap.get("flags", []) or []:
            try:
                s.flags.append(Flag(**f))
            except Exception:
                pass
        for p in snap.get("persistence", []) or []:
            try:
                s.persistence.append(PersistenceItem(**p))
            except Exception:
                pass
        for of in snap.get("operational_facts", []) or []:
            try:
                s.operational_facts.append(OperationalFact(**of))
            except Exception:
                pass
        for ach in snap.get("achievements", []) or []:
            try:
                s.achievements.append(Achievement(**ach))
            except Exception:
                pass
        recon = snap.get("recon", {}) or {}
        s.recon.host_names.update(recon.get("host_names", {}) or {})
        s.recon.os_info.update(recon.get("os_info", {}) or {})
        for p in recon.get("open_ports", []) or []:
            s.recon.open_ports.append(p)
        # Old format migration: recon.users and identified_users → identities
        for iu in recon.get("identified_users", []) or []:
            try:
                s.add_identity(
                    username=iu.get("username", ""), service=iu.get("service", ""),
                    location=f"{iu.get('service', '')} {iu.get('host', '')}".strip(),
                    notes=iu.get("notes", ""), source_agent=iu.get("source_agent", ""))
            except Exception:
                pass
        migrated_users = {i.username for i in s.identities if i.username}
        for u in recon.get("users", []) or []:
            if u and u not in migrated_users:
                s.add_identity(username=u)
        for g in recon.get("groups", []) or []:
            if g and g not in s.recon.groups:
                s.recon.groups.append(g)
        for sh in recon.get("shares", []) or []:
            if sh and sh not in s.recon.shares:
                s.recon.shares.append(sh)
        for svc in snap.get("services", []) or []:
            try:
                s.services.append(dict(svc))
            except Exception:
                pass
        for hyp in snap.get("hypotheses", []) or []:
            try:
                s.hypotheses.append(Hypothesis(**hyp))
            except Exception:
                pass
        for cov in snap.get("coverage", []) or []:
            try:
                s.coverage.append(CoverageEntry(**cov))
            except Exception:
                pass
        return s

    def state_snapshot(self) -> dict:
        """A masked, panel-focused dump of the live state for persisting alongside
        an assessment so the TUI can reload its Hosts/Creds/Flags/change-ledger
        panels later. Secrets are NEVER written in cleartext — only the masked
        form is kept (a reloaded assessment is for review, not re-authentication)."""
        idents = []
        for i in self.identities:
            d = i.model_dump(mode="json")
            d["secret"] = ""                                    # never persist cleartext
            d["secret_hash"] = ""                               # ditto for hashes
            d["secret_masked"] = i.secret_masked or mask_secret(i.secret or i.secret_hash)
            idents.append(d)
        return {
            "target":        self.target,
            "services":      [dict(s) for s in self.services],
            "identities":    idents,
            "flags":         [f.model_dump(mode="json") for f in self.flags],
            "persistence":   [p.model_dump(mode="json") for p in self.persistence],
            "operational_facts": [f.model_dump(mode="json") for f in self.operational_facts],
            "achievements": [a.model_dump(mode="json") for a in self.achievements],
            "recon":         {"os_info":    dict(self.recon.os_info),
                              "host_names": dict(self.recon.host_names),
                              "open_ports": list(self.recon.open_ports),
                              "groups":     list(self.recon.groups),
                              "shares":     list(self.recon.shares)},
            "scope_targets": list(self.scope_targets),
            "out_of_scope":  list(self.out_of_scope),
            "hypotheses":    [h.model_dump(mode="json") for h in self.hypotheses],
            "coverage":      [c.model_dump(mode="json") for c in self.coverage],
        }

    # ── finding deduplication ─────────────────────────────────────────────────

    def find_duplicate(self, title: str, target: str, existing_findings,
                       new_type: str | None = None) -> object | None:
        """Match a same-issue finding by target + fuzzy title. To avoid merging
        genuinely different findings that share words, a fuzzy (non-exact) match
        also requires the same finding type."""
        from core.utils import title_similarity
        norm = (title or "").strip().lower()
        for f in existing_findings:
            if f.target != target:
                continue
            if f.title.strip().lower() == norm:
                return f
            sim = title_similarity(title, f.title)
            if sim >= 0.6 and (new_type is None or f.type == new_type):
                return f
        return None

    # ── followup queue ────────────────────────────────────────────────────────

    def request_followup(self, agent_name: str, target: str, context: str = "") -> bool:
        for existing in self.followup_queue:
            if existing["agent_name"] == agent_name and existing["target"] == target:
                return False
        self.followup_queue.append({
            "agent_name": agent_name,
            "target": target,
            "context": context,
        })
        return True

    def drain_followup_queue(self) -> list[dict]:
        items = list(self.followup_queue)
        self.followup_queue.clear()
        return items

    # ── recon extraction ──────────────────────────────────────────────────────

    def ingest_tool_result(self, tool_name: str, result: dict, source_agent: str = ""):
        if not isinstance(result, dict) or "error" in result:
            return

        if tool_name == "nmap_scan":
            for host in result.get("hosts", []):
                ip = host.get("ip", "")
                for p in host.get("open_ports", []):
                    product = p.get("product", "")
                    version = p.get("version", "")
                    extra   = p.get("extra_info", "")
                    # Fingerprint banner: product + version + extra (e.g.
                    # "nginx 1.26.3 (Ubuntu)", "OpenSSH 9.9p1 Ubuntu", "MinIO").
                    banner = " ".join(x for x in (product, version) if x).strip()
                    if extra:
                        banner = f"{banner} ({extra})".strip() if banner else extra
                    port_key = f"{ip}:{p.get('port')}/{p.get('protocol', 'tcp')}"
                    if port_key not in self._port_keys:
                        self._port_keys.add(port_key)
                        self.recon.open_ports.append({
                            "host":     ip,
                            "port":     p.get("port"),
                            "protocol": p.get("protocol", "tcp"),
                            "service":  p.get("service", ""),
                            "version":  banner,
                        })
                os_matches = host.get("os_matches", [])
                if ip and os_matches and ip not in self.recon.os_info:
                    self.recon.os_info[ip] = os_matches[0].get("name", "")
                # nmap-resolved hostnames are structured tool output — keep them.
                # A vhost the agent reads out of a redirect/cert/page is its own
                # call: it records that via record_service(hostname=...).
                for hn in host.get("hostnames", []):
                    if hn:
                        self._register_host_identity(ip, hn)

        elif tool_name == "masscan":
            host = result.get("target", "")
            for p in result.get("ports", []):
                port_key = f"{host}:{p.get('port')}/{p.get('proto', 'tcp')}"
                if port_key not in self._port_keys:
                    self._port_keys.add(port_key)
                    self.recon.open_ports.append({
                        "host":     host,
                        "port":     p.get("port"),
                        "protocol": p.get("proto", "tcp"),
                        "service":  "",
                        "version":  "",
                    })

        elif tool_name == "hosts_entry":
            # The agent mapped these vhosts to an IP in the local resolver — a deliberate
            # "this name lives at this host" declaration. Auto-scope each against that IP
            # (a no-op when the IP isn't in scope, and it still honors out-of-scope), so a
            # vhost tied to the in-scope target is itself in scope.
            ip = result.get("ip", "")
            for hn in result.get("added", []):
                self._register_web_vhost(ip, hn)

        elif tool_name == "port_forward":
            # A pivot exposes an internal service — record it on the board so it isn't
            # invisible. Loopback service → it lives ON the foothold (bind=loopback);
            # an internal IP → its own host, reached via the foothold. Either way the
            # channel (where to hit it locally) is pinned as a fact.
            if result.get("action") == "start":
                foothold = (result.get("foothold") or "").strip()
                local    = result.get("local", "")
                svc = internal_service_from_forward(result)
                if svc:
                    self.annotate_service(host=svc["host"], port=svc["port"],
                                          bind=svc["bind"], source_agent=source_agent)
                    where = "loopback" if svc["bind"] else svc["host"]
                    self.record_fact(kind="channel",
                        statement=(f"{where}:{svc['port']} on {svc['host']} "
                                   f"reachable at {local} via {foothold}"),
                        evidence=result.get("spec", local), scope=svc["host"])
                elif foothold:                       # SOCKS/dynamic — whole-subnet channel
                    self.record_fact(kind="channel",
                        statement=f"SOCKS proxy at {local} reaches the internal network via {foothold}",
                        evidence=result.get("spec", local), scope=foothold)

        elif tool_name in ("enum4linux_ng", "rpcclient", "ldapsearch_query"):
            # User extraction is handled by the LLM via record_identity — the agent
            # has the context to assign realm, service, and notes accurately.
            # Only structured data (groups, shares) is extracted code-side.
            for g in result.get("groups", []):
                name = g if isinstance(g, str) else g.get("name", "")
                if name and name not in self.recon.groups:
                    self.recon.groups.append(name)
            for s in result.get("shares", []):
                if s not in self.recon.shares:
                    self.recon.shares.append(s)

        elif tool_name == "hydra":
            svc  = result.get("service", "")
            host = result.get("host") or result.get("target") or ""
            for cred in result.get("found_credentials", []):
                self.add_identity(
                    username=cred.get("login") or cred.get("username"),
                    secret=cred.get("password", ""),
                    service=svc, secret_type="password",
                    port=result.get("port"),
                    location=f"{svc} {host}".strip(),
                    source_agent=source_agent,
                    verified=True,
                )

        elif tool_name == "netexec":
            if result.get("authenticated") and result.get("password"):
                proto = result.get("protocol", "smb")
                host  = result.get("host") or result.get("target") or ""
                self.add_identity(
                    username=result.get("username"),
                    secret=result.get("password", ""),
                    service=proto, secret_type="password",
                    location=f"{proto} {host}".strip(),
                    source_agent=source_agent,
                    verified=True,
                )
            for s in result.get("shares", []):
                if s not in self.recon.shares:
                    self.recon.shares.append(s)

        elif tool_name in ("hashcat_crack", "john"):
            # Back-fill cleartext on the original hash identity — the secret field
            # gets the cracked plaintext, secret_hash keeps the original hash.
            for c in result.get("cracked", []):
                plaintext = c.get("plaintext")
                if not plaintext:
                    continue
                hash_val = c.get("hash", "")
                matched = False
                if hash_val:
                    for existing in self.identities:
                        if existing.secret_hash and hash_val in existing.secret_hash:
                            existing.secret = plaintext
                            existing.secret_masked = mask_secret(plaintext)
                            existing.secret_type = "password"
                            existing.verified = True
                            if c.get("username") and not existing.username:
                                existing.username = c["username"]
                            matched = True
                if not matched:
                    self.add_identity(
                        secret=plaintext,
                        username=c.get("username") or None,
                        location=c.get("location") or "cracked hash",
                        source_agent=source_agent,
                        verified=True,
                        secret_type="password",
                    )

    # ── context block ─────────────────────────────────────────────────────────

    def has_context(self) -> bool:
        """True when there is anything worth handing to an agent — accumulated
        work OR operator-seeded intel. Gates whether build_context_block is
        injected into the prompt. Must fire on a COLD start that carries seeded
        identities or an operator brief, not just once tool_log is non-empty —
        otherwise pre-loaded /cred entries never reach the first agent."""
        return bool(
            self.tool_log or self.identities or self.flags
            or self.handoffs or self.persistence or self.achievements
            or self.hypotheses or self.coverage
            or self.recon.open_ports or self.recon.host_names
            or self.tech_context or self.focus_areas or self.out_of_scope
        )

    def build_context_block(self, all_findings=None) -> str:
        lines = ["=== Engagement State ===", ""]

        # Operator brief — background the operator provided at intake
        if self.tech_context or self.focus_areas or self.out_of_scope:
            lines.append("**Operator brief:**")
            if self.tech_context:
                lines.append(f"  Background: {self.tech_context}")
            if self.focus_areas:
                lines.append(f"  Focus: {', '.join(self.focus_areas)}")
            if self.out_of_scope:
                lines.append(f"  OUT OF SCOPE (never touch): {', '.join(self.out_of_scope)}")
            lines.append("")

        # Handoff from prior agents — their own close-out: what they tested, what
        # worked/didn't, and the leads they judged most promising. This is the
        # narrative the tool log and findings can't carry on their own; read it
        # first so you build on prior work instead of re-deriving it.
        if self.handoffs:
            lines.append("**Handoff from prior agents** (build on this — do not start from scratch):")
            for h in self.handoffs:
                who = h.get("agent", "") or "agent"
                lines.append(f"  ── {who} ──")
                for para in (h.get("summary", "") or "").splitlines():
                    if para.strip():
                        lines.append(f"  {para.strip()}")
            lines.append("")

        # Confirmed operational facts — the durable "how to act on this target" the next
        # run would otherwise re-derive from the artifacts (target arch, working channel,
        # blind-shell status). Sits up top with the handoff: read it before the tool log.
        # A corrected fact renders as ✗ CORRECTED for a cycle so a reversal is impossible.
        if self.operational_facts:
            confirmed = [f for f in self.operational_facts if f.status == "confirmed"]
            inval     = [f for f in self.operational_facts if f.status == "invalidated"]
            disproven = [f for f in self.operational_facts if f.status == "disproven"]
            if confirmed or inval or disproven:
                lines.append("**Confirmed operational facts** (established this engagement — "
                             "act on these, do NOT re-derive or contradict them):")
                for f in confirmed[-self._FACT_CAP:]:
                    sc = f" [{f.scope}]" if f.scope else ""
                    lines.append(f"  • ({f.kind}){sc} {f.statement}  (id={f.id})")
                    if f.evidence:
                        ev = " ".join(f.evidence.split())
                        lines.append(f"      evidence: {ev[:120]}" + ("…" if len(ev) > 120 else ""))
                for f in inval[-self._FACT_INVAL_KEEP:]:
                    lines.append(f"  ✗ CORRECTED (was wrong): {f.statement}")
                for f in disproven[-self._FACT_INVAL_KEEP:]:
                    ev = f" — {f.evidence}" if f.evidence else ""
                    lines.append(f"  ✗ DISPROVEN: {f.statement}{ev}")
                lines.append("")

        # Proven achievements — capabilities already demonstrated. Agents should
        # pursue remaining attack surface and alternate paths, not re-prove these.
        if self.achievements:
            lines.append("**Proven capabilities** (already demonstrated — pursue remaining "
                         "attack surface, don't re-execute these endpoints):")
            for a in self.achievements:
                sc = f" @ {a.scope}" if a.scope else ""
                lines.append(f"  ★ {a.capability}{sc} — {a.description}")
            lines.append("")

        # Open hypotheses — testable claims the agent should prove or disprove.
        open_hyp = [h for h in self.hypotheses if h.status == "open"]
        recent_closed = [h for h in self.hypotheses if h.status != "open"][-5:]
        disproven = [h for h in self.hypotheses if h.status == "disproven"]
        if open_hyp or recent_closed:
            lines.append("**Hypotheses** (consult BEFORE choosing your next action — do not re-test disproven claims):")
            for h in open_hyp[:8]:
                srf = f" [surface {h.surface_id}]" if h.surface_id else ""
                lines.append(f"  ○ {h.claim}{srf}  (id={h.id})")
                if h.basis:
                    lines.append(f"      basis: {h.basis[:120]}")
            for h in recent_closed:
                mark = "✓" if h.status == "confirmed" else "✗"
                lines.append(f"  {mark} [{h.status.upper()}] {h.claim}")
                if h.outcome:
                    lines.append(f"      → {h.outcome[:120]}")
            lines.append("")

        # Coverage frontier — what attack categories have been tried per surface.
        if self.coverage:
            surface_by_id = {s.id: s for s in self.surfaces}
            active_ids = {s.id for s in self.surfaces if s.status in ("active", "pending")}
            cov_by_surface: dict[str, list] = {}
            for c in self.coverage:
                if active_ids and c.surface_id not in active_ids:
                    continue
                cov_by_surface.setdefault(c.surface_id, []).append(c)
            if cov_by_surface:
                lines.append("**Coverage frontier** (consult BEFORE your next action — focus on untested categories, do not repeat ✓/− categories):")
                for sid, entries in list(cov_by_surface.items())[:6]:
                    s = surface_by_id.get(sid)
                    label = s.label if s else sid[:8]
                    lines.append(f"  {label}:")
                    for c in entries:
                        sym = "✓" if c.result == "found" else ("−" if c.result == "negative" else "…")
                        tool_note = f" ({c.tool})" if c.tool else ""
                        lines.append(f"    {sym} {c.category}{tool_note}")
                        if c.detail:
                            lines.append(f"        {c.detail[:120]}")
                lines.append("")

        # Tool log — last 30 entries. The most recent few also carry their actual
        # output snippet (not just the one-line summary) so the next agent inherits
        # the real command results, not "exit 0 out:1450b". Older entries stay terse;
        # full raw output for any of them is in the captured artifacts (below).
        if self.tool_log:
            lines.append("**Work already completed** (do not repeat these — full output is in the captured artifacts):")
            recent = self.tool_log[-30:]
            detail_from = len(recent) - 6        # show a short output head for the last 6 only
            for i, entry in enumerate(recent):
                cmd = entry.command or entry.tool_name
                lines.append(f"  [{entry.agent}] {cmd}")
                # The summary IS the supporting line — the distilled result of the call.
                if entry.summary:
                    lines.append(f"    → {entry.summary}")
                # Raw output rides as a short head only; the full bytes are on disk
                # (artifact index below) — grep_artifact pulls them on demand.
                if i >= detail_from and entry.truncated_output:
                    out = entry.truncated_output.strip()
                    body = out.splitlines()
                    for ln in body[:4]:
                        lines.append(f"      {ln[:300]}" + ("…" if len(ln) > 300 else ""))
                    if len(body) > 4 or len(out) > 1200:
                        lines.append("      … (full output in artifacts — grep_artifact to query)")
            lines.append("")

        # Identities (credentials + discovered users)
        idents_with_secret = [i for i in self.identities if i.secret or i.secret_hash]
        idents_no_secret = [i for i in self.identities if not i.secret and not i.secret_hash and i.username]
        if idents_with_secret:
            lines.append("**Credentials found** (use these verbatim against applicable services):")
            for i in idents_with_secret:
                bits = []
                if i.service:
                    bits.append(f"service={i.service}")
                if i.realm:
                    bits.append(f"realm={i.realm}")
                if i.username:
                    bits.append(f"user={i.username}")
                if i.secret:
                    bits.append(f"secret={i.secret}")
                if i.secret_hash:
                    bits.append(f"hash={i.secret_hash}")
                if i.secret_format:
                    bits.append(f"format={i.secret_format}")
                if i.locations:
                    bits.append(f"works@ {', '.join(i.locations)}")
                if i.verified:
                    bits.append("✓verified")
                lines.append("  " + "  ".join(bits))
            lines.append("")
        if idents_no_secret:
            lines.append(f"**Identified users:** {', '.join(i.username for i in idents_no_secret[:30])}")
            lines.append("")

        # Auth attempts already made — do not repeat these
        if self.auth_attempts:
            lines.append("**Auth already attempted** (do NOT re-try the same combination):")
            for a in self.auth_attempts[-20:]:
                u = f"{a.username}:" if a.username else ""
                lines.append(f"  [{a.result.upper()}] {u}{a.secret_masked} → "
                             f"{a.service}@{a.host}{(':' + str(a.port)) if a.port else ''}")
            lines.append("")

        # Recon summary
        if self.recon.open_ports:
            lines.append("**Open ports:**")
            for p in self.recon.open_ports[:25]:
                svc = f"{p.get('service', '')} {p.get('version', '')}".strip()
                lines.append(
                    f"  {p.get('host', '')}:{p.get('port', '')}/"
                    f"{p.get('protocol', 'tcp')}"
                    + (f"  — {svc}" if svc else "")
                )
            lines.append("")

        if self.recon.groups:
            lines.append(f"**Groups:** {', '.join(self.recon.groups[:15])}")
        if self.recon.shares:
            names = [s.get("name", str(s)) for s in self.recon.shares[:15]]
            lines.append(f"**Shares:** {', '.join(names)}")
        # Services the agent has identified (app/tech) — its own annotations.
        svc_bits = []
        for s in self.services[:15]:
            label = f"{s.get('host', '')}" + (f":{s['port']}" if s.get("port") else "")
            detail = " ".join(x for x in (s.get("app"), s.get("version"), s.get("tech")) if x)
            if detail:
                svc_bits.append(f"{label} {detail}".strip())
        if svc_bits:
            lines.append(f"**Identified services:** {'; '.join(svc_bits)}")

        # Findings summary. Sorted CONFIRMED-first, then by severity — a proven fact
        # always outranks an unconfirmed lead, so an agent-labelled "critical" guess
        # can't dominate the block over something actually reproduced. Each detailed
        # entry renders one evidence line (claim + the single supporting datum); full
        # context lives in the artifacts.
        main_findings = [f for f in (all_findings or []) if f.type != "dead_end"]
        if main_findings:
            sev_sort = sorted(
                main_findings,
                key=lambda f: (f.verified, SEV_ORDER.get(f.severity, 0)),
                reverse=True,
            )
            lines.append(
                f"\n**Findings so far ({len(sev_sort)} total)** — [CONFIRMED] = reproduced/"
                "exploited with evidence; [UNCONFIRMED] = a LEAD still to be proven (e.g. a CVE "
                "inferred from a version/banner), NOT an established fact:")
            DETAIL_N = 3
            SUMMARY_N = 30
            for i, f in enumerate(sev_sort[:SUMMARY_N]):
                status = "CONFIRMED" if f.verified else "UNCONFIRMED"
                lines.append(f"  [{f.severity.upper()}] [{status}] {f.title}  (id={f.id})")
                if i < DETAIL_N:
                    desc = " ".join((f.description or "").split())
                    if desc:
                        lines.append(f"      {desc[:140]}" + ("…" if len(desc) > 140 else ""))
                    ev = next(iter((f.evidence or {}).items()), None)
                    if ev:
                        vs = " ".join(str(ev[1]).split())
                        lines.append(f"      evidence: {ev[0]}={vs[:100]}" + ("…" if len(vs) > 100 else ""))
            if len(sev_sort) > SUMMARY_N:
                lines.append(f"  ... and {len(sev_sort) - SUMMARY_N} more")
            lines.append("")

        # Confirmed dead-ends — banked negatives (an attempt that provably failed), so
        # they aren't re-checked. Gated: must be verified AND carry evidence (a command
        # behind it), never an exploitability guess. Advisory, not absolute — scoped to
        # the access noted, and a new foothold/credential can reopen them.
        dead_ends = [f for f in (all_findings or [])
                     if f.type == "dead_end" and f.verified and f.evidence]
        if dead_ends:
            lines.append("**Confirmed dead-ends** (don't re-check at the SAME access level — "
                         "a new foothold/credential can reopen these):")
            for f in dead_ends[:12]:
                lines.append(f"  ✗ {f.title}")
                ev = next(iter((f.evidence or {}).items()), None)
                if ev:
                    vs = " ".join(str(ev[1]).split())
                    lines.append(f"      {ev[0]}={vs[:100]}" + ("…" if len(vs) > 100 else ""))
            lines.append("")

        lines += [
            "**Rules:**",
            "- Do NOT re-run tools already in the work log with the same target/parameters.",
            "- A finding marked [UNCONFIRMED] is a LEAD, not a fact — a CVE/vulnerability inferred "
            "from a version or banner is NOT confirmed exploitable until you actually reproduce it. "
            "Treat it as something to prove (and only then annotate it verified=true); do not report "
            "or build on it as if it were already exploited.",
            "- Use found credentials against all applicable services (SSH, SMB, WinRM, FTP, etc.).",
            "- If you discover a new host or network segment, call queue_followup to schedule enumeration.",
            "",
        ]

        return "\n".join(lines)

    def build_situation_brief(self, all_findings=None) -> str:
        """Compact structural snapshot injected after context compaction so the
        agent retains awareness of engagement state despite narrative loss."""
        parts = ["[Situation brief — structural state after compaction]"]

        # Surfaces
        if self.surfaces:
            active = [s for s in self.surfaces if s.status == "active"]
            exhausted = [s for s in self.surfaces if s.status == "exhausted"]
            pending = [s for s in self.surfaces if s.status == "pending"]
            parts.append(f"Surfaces: {len(active)} active, {len(pending)} pending, {len(exhausted)} exhausted")
            surface_by_id = {s.id: s for s in self.surfaces}
            for s in active[:8]:
                lineage = ""
                if s.parent_id and s.parent_id in surface_by_id:
                    p = surface_by_id[s.parent_id]
                    lineage = f" ← {p.label or p.host}"
                parts.append(f"  ● {s.host}:{s.port}/{s.service or '?'} [{s.status}]{lineage}")

        # Credentials
        creds = [i for i in self.identities if i.secret or i.secret_hash]
        if creds:
            parts.append(f"Credentials: {len(creds)} found")
            for c in creds[:6]:
                svc = f" ({c.service})" if c.service else ""
                ver = " ✓verified" if c.verified else ""
                parts.append(f"  • {c.username or '?'}{svc} @ {c.realm or '?'}{ver}")

        # Findings
        findings = all_findings or []
        confirmed = [f for f in findings if f.verified and f.type != "dead_end"]
        unconfirmed = [f for f in findings if not f.verified and f.type != "dead_end"]
        dead = [f for f in findings if f.type == "dead_end"]
        if findings:
            parts.append(f"Findings: {len(confirmed)} confirmed, {len(unconfirmed)} unconfirmed, {len(dead)} dead-ends")
            for f in confirmed[:5]:
                parts.append(f"  ★ [{f.severity}] {f.title}")

        # Achievements
        if self.achievements:
            parts.append(f"Achievements: {len(self.achievements)}")
            for a in self.achievements:
                parts.append(f"  ★ {a.capability}: {a.description}")

        # Facts
        active_facts = [f for f in self.operational_facts if f.status == "confirmed"]
        if active_facts:
            parts.append(f"Active facts: {len(active_facts)}")
            for f in active_facts[-5:]:
                parts.append(f"  • ({f.kind}) {f.statement}")

        # Hypotheses
        open_hyp = [h for h in self.hypotheses if h.status == "open"]
        if open_hyp:
            parts.append(f"Open hypotheses: {len(open_hyp)}")
            for h in open_hyp[:5]:
                parts.append(f"  ○ {h.claim}  (id={h.id})")

        # Coverage frontier (compact)
        if self.coverage:
            active_ids = {s.id for s in self.surfaces if s.status in ("active", "pending")}
            covered_cats = set()
            for c in self.coverage:
                if active_ids and c.surface_id not in active_ids:
                    continue
                covered_cats.add(c.category)
            if covered_cats:
                parts.append(f"Coverage categories tested: {', '.join(sorted(covered_cats))}")

        # Flags
        if self.flags:
            parts.append(f"Flags captured: {len(self.flags)}")

        if len(parts) == 1:
            return ""
        return "\n".join(parts)
