"""Ultron local self-learning & adaptation engine.

Learns safely from previous interactions stored strictly in a local SQLite DB
(~/.openjarvis/ultron_learning.db) and feeds concise, redacted adaptations back
into Ultron's system prompt so it improves over time:

1. User preferences & corrections ("always ...", "never ...", "next time ...",
   "prefer ...", "instead use ...").
2. Recurring tool failure patterns (structured error signatures so Ultron avoids
   repeating mistakes).
3. Frequently used tools / habits.

Safety (OWASP LLM01 / memory poisoning):
- Never learns from untrusted tool output (web pages, emails, PDFs, notifications).
- Only learns preferences from the user's OWN message text, redacted through
  ultron_safety.redact().
- You can inspect, teach, or delete any learned lesson anytime via
  learned_insights, teach_preference, and forget_lesson.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import threading
import time
from typing import Any

from ultron.core.paths import get_config_dir
from ultron.server.ultron_safety import redact

logger = logging.getLogger(__name__)

_DB_LOCK = threading.Lock()
_PREF_RE = re.compile(
    r"\b(always|never|don'?t ever|prefer|next time|from now on|instead use|remember to|use .* instead)\b",
    re.I,
)
_FAIL_RE = re.compile(
    r"(couldn'?t|failed|error|not found|not connected|timed out|refused|blocked|ultron_empty_geometry)",
    re.I,
)


def _fn(
    name: str,
    desc: str,
    props: dict[str, Any] | None = None,
    required: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": desc,
            "parameters": {
                "type": "object",
                "properties": props or {},
                **({"required": required} if required else {}),
            },
        },
    }


TOOLS: list[dict[str, Any]] = [
    _fn(
        "learned_insights",
        "Show what Ultron has learned from previous interactions (user preferences, recurring tool issues it avoids, and top habits).",
    ),
    _fn(
        "teach_preference",
        "Explicitly save a lasting rule or preference so Ultron adapts future behavior (e.g. 'Always export Blender models as GLB').",
        {"rule": {"type": "string"}},
        ["rule"],
    ),
    _fn(
        "forget_lesson",
        "Delete a learned preference or failure lesson matching a keyword.",
        {"keyword": {"type": "string"}},
        ["keyword"],
    ),
]

NAMES = {t["function"]["name"] for t in TOOLS}


def _db() -> sqlite3.Connection:
    path = get_config_dir() / "ultron_learning.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=5.0)
    con.row_factory = sqlite3.Row
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS lessons (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,           -- 'preference' | 'failure'
            text TEXT NOT NULL UNIQUE,
            hits INTEGER NOT NULL DEFAULT 1,
            updated_at REAL NOT NULL
        )
        """
    )
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS tool_stats (
            tool TEXT PRIMARY KEY,
            ok_count INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL
        )
        """
    )
    con.commit()
    return con


def _save_lesson(kind: str, text: str) -> None:
    clean = redact(re.sub(r"\s+", " ", (text or "").strip()))[:200]
    if len(clean) < 6:
        return
    now = time.time()
    try:
        with _DB_LOCK, _db() as con:
            cur = con.execute("SELECT id, hits FROM lessons WHERE text = ?", (clean,))
            row = cur.fetchone()
            if row:
                con.execute(
                    "UPDATE lessons SET hits = ?, updated_at = ? WHERE id = ?",
                    (int(row["hits"]) + 1, now, int(row["id"])),
                )
            else:
                con.execute(
                    "INSERT INTO lessons (kind, text, hits, updated_at) VALUES (?, ?, 1, ?)",
                    (kind, clean, now),
                )
            # Keep DB compact (max 60 lessons).
            con.execute(
                """
                DELETE FROM lessons WHERE id NOT IN (
                    SELECT id FROM lessons ORDER BY kind='preference' DESC, hits DESC, updated_at DESC LIMIT 60
                )
                """
            )
            con.commit()
    except Exception as exc:
        logger.debug("self_learn save skipped: %s", exc)


def observe_user_message(said: str) -> None:
    """Capture explicit preferences/corrections from the user's own words."""
    text = (said or "").strip()
    # Skip attached file tags and very short confirmations.
    text = re.sub(r"^\[Attached [^\]]+\]\s*", "", text).strip()
    if len(text) < 12 or len(text) > 220:
        return
    if _PREF_RE.search(text):
        _save_lesson("preference", text)


def record_tool_outcome(tool: str, args: dict[str, Any], result: str) -> None:
    """Update tool reliability stats and remember recurring failure patterns."""
    if not tool or tool in NAMES:
        return
    res = (result or "").strip()
    failed = bool(_FAIL_RE.search(res[:180])) and "untrusted data" not in res[:60].lower()
    err_note = ""
    if failed:
        # Keep only a short redacted summary — never store raw untrusted payloads.
        err_note = redact(re.sub(r"\s+", " ", res))[:140]
        _save_lesson("failure", f"Tool {tool} hit: {err_note}")
    now = time.time()
    try:
        with _DB_LOCK, _db() as con:
            cur = con.execute(
                "SELECT ok_count, fail_count FROM tool_stats WHERE tool = ?", (tool,)
            )
            row = cur.fetchone()
            if row:
                ok_c = int(row["ok_count"]) + (0 if failed else 1)
                fl_c = int(row["fail_count"]) + (1 if failed else 0)
                con.execute(
                    "UPDATE tool_stats SET ok_count=?, fail_count=?, last_error=?, updated_at=? WHERE tool=?",
                    (ok_c, fl_c, err_note if failed else "", now, tool),
                )
            else:
                con.execute(
                    "INSERT INTO tool_stats (tool, ok_count, fail_count, last_error, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (tool, 0 if failed else 1, 1 if failed else 0, err_note, now),
                )
            con.commit()
    except Exception as exc:
        logger.debug("self_learn stats skipped: %s", exc)


def summary() -> dict[str, Any]:
    """Return structured learning insights for the API and UI."""
    try:
        with _DB_LOCK, _db() as con:
            prefs = [
                dict(r)
                for r in con.execute(
                    "SELECT text, hits, updated_at FROM lessons WHERE kind='preference' "
                    "ORDER BY hits DESC, updated_at DESC LIMIT 12"
                ).fetchall()
            ]
            fails = [
                dict(r)
                for r in con.execute(
                    "SELECT text, hits, updated_at FROM lessons WHERE kind='failure' "
                    "ORDER BY hits DESC, updated_at DESC LIMIT 8"
                ).fetchall()
            ]
            tools = [
                dict(r)
                for r in con.execute(
                    "SELECT tool, ok_count, fail_count, last_error FROM tool_stats "
                    "ORDER BY (ok_count + fail_count) DESC LIMIT 10"
                ).fetchall()
            ]
        return {"preferences": prefs, "failure_lessons": fails, "top_tools": tools}
    except Exception:
        return {"preferences": [], "failure_lessons": [], "top_tools": []}


def prompt_context(max_chars: int = 700) -> str:
    """Compact adaptive context appended to Ultron's system prompt."""
    data = summary()
    parts: list[str] = []
    if data["preferences"]:
        items = "; ".join(p["text"] for p in data["preferences"][:6])
        parts.append(f"User preferences learned: {items}.")
    if data["failure_lessons"]:
        items = "; ".join(f["text"] for f in data["failure_lessons"][:3])
        parts.append(f"Past issues to avoid/verify: {items}.")
    if data["top_tools"]:
        favs = ", ".join(
            f"{t['tool']} ({t['ok_count']} ok)"
            for t in data["top_tools"][:4]
            if t["ok_count"] > 0
        )
        if favs:
            parts.append(f"Frequently used tools: {favs}.")
    if not parts:
        return ""
    text = " LEARNED ADAPTATIONS: " + " ".join(parts)
    return text[:max_chars]


def run(name: str, args: dict[str, Any], said: str = "") -> Any:
    if name == "learned_insights":
        data = summary()
        lines: list[str] = []
        if data["preferences"]:
            lines.append("Preferences: " + "; ".join(p["text"] for p in data["preferences"][:6]))
        if data["failure_lessons"]:
            lines.append("Past issues tracked: " + "; ".join(f["text"] for f in data["failure_lessons"][:4]))
        if data["top_tools"]:
            lines.append(
                "Top tools: "
                + ", ".join(
                    f"{t['tool']} ({t['ok_count']} ok/{t['fail_count']} fail)"
                    for t in data["top_tools"][:6]
                )
            )
        return "\n".join(lines) if lines else "I haven't learned any preferences or patterns yet."

    if name == "teach_preference":
        rule = str(args.get("rule", "") or "").strip()
        if len(rule) < 5:
            return "Please tell me the preference or rule to remember."
        _save_lesson("preference", rule)
        return f"Learned and saved: {redact(rule)[:200]}"

    if name == "forget_lesson":
        kw = str(args.get("keyword", "") or "").strip().lower()
        if not kw:
            return "Tell me which learned preference or lesson keyword to forget."
        with _DB_LOCK, _db() as con:
            cur = con.execute("DELETE FROM lessons WHERE lower(text) LIKE ?", (f"%{kw}%",))
            deleted = cur.rowcount
            con.commit()
        return (
            f"Forgot {deleted} learned item(s) matching '{kw}'."
            if deleted
            else f"No learned items matched '{kw}'."
        )

    return f"Unknown learning tool {name}"
