"""Dedicated Telegram chat bridge for Ultron.

When TELEGRAM_BOT_TOKEN is set in ~/.openjarvis/cloud-keys.env, this starts a
lightweight background long-poller locked strictly to TELEGRAM_ALLOWED_CHAT_IDS.
Any message you send to that specific Telegram chat is routed through
``ultron_brain.reply()`` with ALL tools enabled (PC control, Android control,
screen vision, Blender 5.0, WhatsApp Desktop sending, reminders, Gmail, etc.),
and Ultron replies directly in that chat.

Security:
- If TELEGRAM_ALLOWED_CHAT_IDS is empty, NO commands are executed. Instead,
  the bot only replies with the sender's chat ID so you can lock it down.
- Messages from any chat ID not in TELEGRAM_ALLOWED_CHAT_IDS are silently ignored.
- The bot token is never logged.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

import httpx

logger = logging.getLogger(__name__)
# httpx logs full request URLs at INFO; Telegram URLs contain the bot token.
logging.getLogger("httpx").setLevel(logging.WARNING)

_STARTED = False
_LOCK = threading.Lock()
_HISTORY: dict[str, list[dict[str, str]]] = {}
_STATE: dict[str, Any] = {
    "running": False,
    "configured": False,
    "allowed_chats": 0,
    "last_poll_ok": False,
    "last_error": "",
}


def _token() -> str:
    return os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()


def _allowed_chat_ids() -> set[str]:
    raw = os.environ.get("TELEGRAM_ALLOWED_CHAT_IDS", "").strip()
    return {item.strip() for item in raw.split(",") if item.strip()}


def status() -> dict[str, Any]:
    return {
        **_STATE,
        "configured": bool(_token()),
        "allowed_chats": len(_allowed_chat_ids()),
    }


def _send_message(token: str, chat_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = (text or "Done.").strip()
    # Telegram caps each message at 4096 chars.
    chunks = [body[i : i + 3900] for i in range(0, len(body), 3900)] or ["Done."]
    for chunk in chunks:
        try:
            httpx.post(
                url,
                json={"chat_id": chat_id, "text": chunk},
                timeout=20.0,
            )
        except Exception as exc:
            logger.warning("Telegram send failed for chat %s: %s", chat_id, exc)


def _send_typing(token: str, chat_id: str) -> None:
    try:
        httpx.post(
            f"https://api.telegram.org/bot{token}/sendChatAction",
            json={"chat_id": chat_id, "action": "typing"},
            timeout=10.0,
        )
    except Exception:
        pass


def handle_message(token: str, chat_id: str, text: str) -> str | None:
    """Process one incoming Telegram text message. Returns the reply text (or None if ignored)."""
    msg = (text or "").strip()
    if not msg:
        return None
    allowed = _allowed_chat_ids()

    # Always let /id reply so first-time setup is effortless.
    if msg.lower() == "/id":
        return f"Your Telegram chat ID is: {chat_id}"

    # Fail closed: if no allowed chat ID is configured, never run tools/commands.
    if not allowed:
        return (
            f"Ultron is not locked to a chat yet. Your chat ID is: {chat_id}\n"
            f"Add TELEGRAM_ALLOWED_CHAT_IDS={chat_id} to ~/.openjarvis/cloud-keys.env "
            f"and restart Ultron to enable commands from this chat."
        )

    if chat_id not in allowed:
        return None

    low = msg.lower()
    if low == "/reset":
        _HISTORY.pop(chat_id, None)
        return "Conversation cleared."
    if low == "/status":
        return "Ultron is online and connected to your laptop."

    from ultron.server import ultron_brain

    _send_typing(token, chat_id)
    history = _HISTORY.setdefault(chat_id, [])
    history.append({"role": "user", "content": msg})
    if len(history) > 20:
        del history[:-20]

    reply_text, pending = ultron_brain.reply(f"telegram:{chat_id}", history)
    reply_text = (reply_text or "").strip() or "Done."
    history.append({"role": "assistant", "content": reply_text})
    if pending:
        # Keep the pending confirmation obvious in chat.
        if "confirm" not in reply_text.lower() and "yes" not in reply_text.lower():
            reply_text += "\n\nReply 'yes' to proceed or 'cancel' to abort."
    return reply_text


def _poll_loop() -> None:
    offset = 0
    _STATE["running"] = True
    while True:
        token = _token()
        if not token:
            _STATE["running"] = False
            _STATE["last_poll_ok"] = False
            return
        try:
            r = httpx.get(
                f"https://api.telegram.org/bot{token}/getUpdates",
                params={"offset": offset, "timeout": 25},
                timeout=35.0,
            )
            r.raise_for_status()
            data = r.json()
            _STATE["last_poll_ok"] = True
            _STATE["last_error"] = ""
            for upd in data.get("result", []):
                offset = max(offset, int(upd.get("update_id", 0)) + 1)
                message = upd.get("message") or upd.get("edited_message") or {}
                chat = message.get("chat") or {}
                chat_id = str(chat.get("id", "")).strip()
                text = str(message.get("text", "") or "").strip()
                if not chat_id or not text:
                    continue
                reply = handle_message(token, chat_id, text)
                if reply:
                    _send_message(token, chat_id, reply)
        except Exception as exc:
            _STATE["last_poll_ok"] = False
            _STATE["last_error"] = type(exc).__name__
            logger.debug("Telegram poll error: %s", type(exc).__name__)
            time.sleep(5)


def start() -> bool:
    """Start the background Telegram chat bridge if TELEGRAM_BOT_TOKEN is set."""
    global _STARTED
    token = _token()
    if not token:
        return False
    with _LOCK:
        if _STARTED:
            return True
        _STARTED = True
        t = threading.Thread(target=_poll_loop, daemon=True, name="ultron-telegram")
        t.start()
        logger.info("Ultron Telegram chat bridge started (locked chats: %d)", len(_allowed_chat_ids()))
        return True
