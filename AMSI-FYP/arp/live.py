"""Opt-in live collector for local Windows event channels.

Off by default. When started by the user it polls the selected channels on
*this* machine with ``Get-WinEvent`` and stores what it reads with provenance
``live`` under a ``live_session`` run. It never reads anything until asked,
never writes to an event log, and never changes a logging or security setting.

Sensor verification is reported as five separate facts, because "the channel
exists" is not "we are collecting from it":

    registered   the channel / provider is known to the system
    enabled      the channel is enabled
    readable     a query against it succeeded under the current account
    available    the channel holds at least one record
    verified     at least one event was actually ingested in this session

ETW providers are checked for registration only. No trace session is opened,
so they are never reported as subscribed or collecting.
"""

from __future__ import annotations

import json
import platform
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from . import analysis, catalog
from .db import connect, dumps, one, rows, utcnow, write
from .parsing import normalise
from .paths import Paths, get_paths

MARKER = "ARP-LIVE-COLLECTOR-7c1e"
CHANNELS = {
    "ps_operational": {"log": "Microsoft-Windows-PowerShell/Operational", "sensors": ["ps_4104", "ps_4103"], "ids": None},
    "sec_4688": {"log": "Security", "sensors": ["sec_4688"], "ids": [4688]},
    "sysmon": {"log": "Microsoft-Windows-Sysmon/Operational", "sensors": ["sysmon"], "ids": None},
    "defender": {"log": "Microsoft-Windows-Windows Defender/Operational", "sensors": ["defender"], "ids": None},
}
ETW = {"etw_amsi": "Microsoft-Antimalware-Scan-Interface", "etw_kernel": "Microsoft-Windows-Kernel-Audit-API-Calls"}

_PS = r"""
# __MARKER__ : read-only event query issued by the AMSI Research Platform live collector
$ErrorActionPreference = 'Stop'
$since = [datetime]::Parse('__SINCE__').ToUniversalTime()
$out = @{}
foreach ($c in (ConvertFrom-Json '__CHANNELS__')) {
  $r = @{ registered = $false; enabled = $null; readable = $false; records = $null; error = $null; events = @() }
  try {
    $l = Get-WinEvent -ListLog $c.log -ErrorAction Stop
    $r.registered = $true; $r.enabled = [bool]$l.IsEnabled; $r.records = $l.RecordCount
  } catch { $r.error = "list: " + $_.Exception.Message }
  if ($r.registered) {
    try {
      $f = @{ LogName = $c.log; StartTime = $since }
      if ($c.ids) { $f.Id = $c.ids }
      $ev = Get-WinEvent -FilterHashtable $f -MaxEvents __MAX__ -ErrorAction Stop
      $r.readable = $true
      $r.events = @($ev | ForEach-Object { @{ Id = $_.Id; RecordId = $_.RecordId; ProcessId = $_.ProcessId; Level = [int]$_.Level;
          TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); Message = [string]$_.Message } })
    } catch {
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $r.readable = $true }
      else { $r.error = "query: " + $_.Exception.Message }
    }
  }
  $out[$c.key] = $r
}
$etw = @{}
try { $p = (logman query providers) -join "`n"; foreach ($n in (ConvertFrom-Json '__ETW__')) { $etw[$n] = $p.Contains($n) } } catch { $etw['_error'] = $_.Exception.Message }
@{ channels = $out; etw = $etw } | ConvertTo-Json -Depth 6 -Compress
"""


def supported() -> bool:
    return platform.system() == "Windows"


def query_channels(keys: list[str], since: datetime, max_events: int = 200, timeout: int = 40) -> dict[str, Any]:
    """One read-only PowerShell invocation. Raises on process failure."""
    chans = [{"key": k, "log": CHANNELS[k]["log"], "ids": CHANNELS[k]["ids"]} for k in keys]
    script = (_PS.replace("__MARKER__", MARKER)
              .replace("__SINCE__", since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
              .replace("__CHANNELS__", json.dumps(chans).replace("'", "''"))
              .replace("__ETW__", json.dumps(list(ETW.values())))
              .replace("__MAX__", str(int(max_events))))
    proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    text = proc.stdout.decode("utf-8", "replace").strip()
    if proc.returncode != 0 or not text:
        raise RuntimeError((proc.stderr.decode("utf-8", "replace") or "PowerShell returned no output").strip()[:400])
    return json.loads(text[text.index("{"):])


class LiveCollector:
    """Singleton-style collector owned by the web application."""

    def __init__(self, paths: Paths | None = None, interval_s: float = 4.0):
        self.paths = paths or get_paths()
        self.interval_s = interval_s
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.reset()

    def reset(self) -> None:
        self.run_id: str | None = None
        self.keys: list[str] = []
        self.started_utc: str | None = None
        self.stopped_utc: str | None = None
        self.polls = 0
        self.last_poll_utc: str | None = None
        self.errors: deque[dict[str, str]] = deque(maxlen=50)
        self.channel_state: dict[str, dict[str, Any]] = {}
        self.etw_state: dict[str, Any] = {}
        self.ingest_times: deque[float] = deque(maxlen=5000)
        self.detections: list[dict[str, Any]] = []
        self.event_total = 0

    @property
    def active(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self, keys: list[str]) -> dict[str, Any]:
        if not supported():
            raise RuntimeError("Live collection reads Windows event channels and is only available on Windows.")
        keys = [k for k in keys if k in CHANNELS]
        if not keys:
            raise ValueError("Select at least one channel.")
        with self._lock:
            if self.active:
                raise RuntimeError("A live session is already running.")
            self.reset()
            self.keys = keys
            self.started_utc = utcnow()
            self.run_id = "live_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            conn = connect(self.paths)
            with write(conn):
                conn.execute(
                    """INSERT INTO runs (run_id, kind, label, run_number, profile_id, parent_run_id, started_utc, finished_utc,
                           duration_s, host, source_dir, harness, status, data_provenance, dataset_sha256, config_id,
                           params_json, notes_json, ingested_utc)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (self.run_id, "live_session", f"Live session {self.started_utc[:19]}Z", None, None, None, self.started_utc,
                     None, None, platform.node(), None, "arp.live (Get-WinEvent polling)", "running", "live", None, None,
                     dumps({"channels": keys, "interval_s": self.interval_s}),
                     dumps(["Live session on the analysis host. Not a lab experiment: no ground truth, not part of any metric."]),
                     self.started_utc))
            conn.close()
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="arp-live", daemon=True)
            self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        t = self._thread
        if t and t.is_alive():
            t.join(timeout=60)
        with self._lock:
            if self.run_id and not self.stopped_utc:
                self.stopped_utc = utcnow()
                conn = connect(self.paths)
                with write(conn):
                    conn.execute("UPDATE runs SET status = 'completed', finished_utc = ? WHERE run_id = ?", (self.stopped_utc, self.run_id))
                conn.close()
        return self.status()

    def _loop(self) -> None:
        conn = connect(self.paths)
        since = datetime.now(timezone.utc) - timedelta(seconds=2)
        engine = None
        try:
            while not self._stop.is_set():
                poll_start = datetime.now(timezone.utc)
                try:
                    data = query_channels(self.keys, since)
                    new = self._ingest(conn, data)
                    if new:
                        engine = engine or analysis.get_engine(conn, self.paths)
                        evs = analysis.load_events(conn, self.run_id)
                        with self._lock:
                            self.detections = engine.evaluate(evs, "enhanced")
                    since = poll_start - timedelta(seconds=1)
                except Exception as exc:  # noqa: BLE001 - surfaced in the UI as a collection error
                    with self._lock:
                        self.errors.appendleft({"utc": utcnow(), "channel": "collector", "error": str(exc)[:300]})
                with self._lock:
                    self.polls += 1
                    self.last_poll_utc = utcnow()
                self._stop.wait(self.interval_s)
        finally:
            conn.close()

    def _ingest(self, conn: Any, data: dict[str, Any]) -> int:
        inserted = 0
        batch = []
        for key, r in (data.get("channels") or {}).items():
            st = self.channel_state.setdefault(key, {"ingested": 0, "last_event_utc": None})
            st.update(registered=bool(r.get("registered")), enabled=r.get("enabled"), readable=bool(r.get("readable")),
                      records=r.get("records"), error=r.get("error"))
            if r.get("error"):
                last = self.errors[0] if self.errors else None
                if not last or last["error"] != r["error"] or last["channel"] != key:
                    self.errors.appendleft({"utc": utcnow(), "channel": key, "error": r["error"][:300]})
            events = r.get("events") or []
            if isinstance(events, dict):
                events = [events]
            for raw in events:
                ev = normalise(raw, CHANNELS[key]["log"])
                if not ev["ts_utc"]:
                    continue
                uid = f"{self.run_id}:{key}:{ev['record_id']}"
                text = json.dumps(ev["fields"], ensure_ascii=False)
                batch.append((uid, self.run_id, None, "live", ev["sensor_id"], ev["channel"], ev["event_code"], ev["record_id"],
                              ev["ts_utc"], ev["pid"], ev["ppid"], ev["process_name"], ev["parent_process_name"],
                              ev["process_guid"], ev["activity"], ev["severity"], "live", 1 if MARKER in text else 0,
                              None, 0, 0, ev["summary"], dumps(ev["fields"]), None, None, None, key))
        if batch:
            with write(conn):
                for b in batch:
                    cur = conn.execute(
                        """INSERT OR IGNORE INTO events (event_uid, run_id, execution_id, attribution, sensor_id, channel, event_code,
                               record_id, ts_utc, pid, ppid, process_name, parent_process_name, process_guid, activity, severity,
                               provenance, is_harness, duplicate_of, truncated, content_withheld, summary, fields_json, raw_file,
                               raw_index, derived_from) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", b[:-1])
                    if cur.rowcount:
                        inserted += 1
                        st = self.channel_state[b[-1]]
                        st["ingested"] += 1
                        st["last_event_utc"] = max(st["last_event_utc"] or "", b[8])
                        self.ingest_times.append(time.time())
        with self._lock:
            self.etw_state = data.get("etw") or {}
            self.event_total += inserted
        return inserted

    def sensors(self) -> list[dict[str, Any]]:
        """Five-fact verification per sensor for the current / last live session."""
        out = []
        for sid, name, channel, ids, _cat, _desc in catalog.SENSORS:
            if sid in ("ps_aux", "system"):
                continue
            key = next((k for k, c in CHANNELS.items() if sid in c["sensors"]), None)
            if sid in ETW:
                reg = self.etw_state.get(ETW[sid])
                out.append({"sensor_id": sid, "name": name, "channel": channel, "selected": False,
                            "registered": reg, "enabled": None, "readable": None, "available": None, "verified": False,
                            "ingested": 0, "last_event_utc": None, "error": self.etw_state.get("_error"),
                            "note": "Registration check only. No ETW trace session is opened; not subscribed, not collecting."})
                continue
            st = self.channel_state.get(key or "", {})
            out.append({"sensor_id": sid, "name": name, "channel": channel, "selected": key in self.keys,
                        "registered": st.get("registered"), "enabled": st.get("enabled"), "readable": st.get("readable"),
                        "available": None if st.get("records") is None else st["records"] > 0,
                        "verified": False, "ingested": 0, "last_event_utc": None, "error": st.get("error"), "note": ""})
        if self.run_id:
            conn = connect(self.paths)
            counts = {r["sensor_id"]: r for r in rows(conn, "SELECT sensor_id, COUNT(*) n, MAX(ts_utc) last FROM events WHERE run_id = ? GROUP BY sensor_id", (self.run_id,))}
            conn.close()
            for s in out:
                c = counts.get(s["sensor_id"])
                if c:
                    s.update(ingested=c["n"], last_event_utc=c["last"], verified=True)
        return out

    def status(self) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            recent = sum(1 for t in self.ingest_times if now - t <= 60)
            return {
                "supported": supported(), "active": self.active, "run_id": self.run_id, "channels": self.keys,
                "started_utc": self.started_utc, "stopped_utc": self.stopped_utc, "polls": self.polls,
                "last_poll_utc": self.last_poll_utc, "interval_s": self.interval_s, "events_total": self.event_total,
                "events_last_60s": recent, "rate_per_min": recent,
                "errors": list(self.errors), "detections": self.detections,
                "available_channels": [{"key": k, "log": v["log"], "sensors": v["sensors"]} for k, v in CHANNELS.items()],
                "mode": "live" if self.active else "historical",
                "statement": ("Collecting from local event channels now." if self.active else
                              "Live collection is not running. Everything shown elsewhere in the application is historical experiment data."),
            }


def last_session(conn: Any) -> dict[str, Any] | None:
    return one(conn, "SELECT run_id, label, started_utc, finished_utc, status FROM runs WHERE kind = 'live_session' ORDER BY started_utc DESC LIMIT 1")


def delete_session(conn: Any, run_id: str) -> int:
    """Remove a live session's events. Lab and emulated runs cannot be deleted this way."""
    r = one(conn, "SELECT kind FROM runs WHERE run_id = ?", (run_id,))
    if not r or r["kind"] != "live_session":
        raise ValueError("Only live sessions can be deleted.")
    with write(conn):
        n = conn.execute("DELETE FROM events WHERE run_id = ?", (run_id,)).rowcount
        conn.execute("DELETE FROM sensor_status WHERE run_id = ?", (run_id,))
        conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
    return n
