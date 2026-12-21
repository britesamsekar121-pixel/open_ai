"""Ultron Android phone control via ADB (USB, Wi-Fi, or Tailscale).

Same interface as pc_control / assistant_tools:
    TOOLS, NAMES, run(name, args, said) and execute(action, args).

Configure the target phone with ULTRON_PHONE_ADB in ~/.openjarvis/cloud-keys.env:
    ULTRON_PHONE_ADB=100.x.y.z:5555   # Tailscale IP + Wireless Debugging port
    # or leave blank to use the single connected USB/ADB device.

Turn off with ULTRON_DISABLE_PHONE_CONTROL=1.

Safety model (OWASP LLM01 / LLM06):
- Low-risk actions (status, open app, media, volume, navigation keys, tap/swipe)
  run directly.
- High-impact actions (placing a phone call, sending an SMS) are held and
  returned as {"confirm": ...}; ultron_brain runs execute() only after the
  user's very next message is a clear yes.
- Screenshots are saved locally and read via the local Ollama vision model so
  your phone screen never leaves your machine.
- Notifications are passed through ultron_safety.redact() and wrapped as
  untrusted data so text in an SMS/chat cannot inject instructions.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

import httpx

from ultron.core.paths import get_config_dir
from ultron.server.ultron_safety import redact

logger = logging.getLogger(__name__)

_NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LOCAL_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
_VISION_MODEL = os.environ.get("ULTRON_VISION_MODEL", "qwen3.5:2b")

_SAFE_SCHEMES = {"http", "https", "tel", "mailto", "geo"}
_PHONE_RE = re.compile(r"^\+?[0-9\s\-().]{3,25}$")
_PKG_RE = re.compile(r"^[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+$")
_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_RISKY_TAP = re.compile(
    r"\b(delete|remove|erase|format|uninstall|send|post|publish|submit|buy|pay|purchase|"
    r"order|transfer|reset|factory|sign out|log ?out|deactivate|block|report)\b",
    re.I,
)

# Friendly app name -> Android package name
_APPS: dict[str, str] = {
    "whatsapp": "com.whatsapp",
    "whatsapp business": "com.whatsapp.w4b",
    "youtube": "com.google.android.youtube",
    "yt": "com.google.android.youtube",
    "chrome": "com.android.chrome",
    "browser": "com.android.chrome",
    "gmail": "com.google.android.gm",
    "email": "com.google.android.gm",
    "mail": "com.google.android.gm",
    "maps": "com.google.android.apps.maps",
    "google maps": "com.google.android.apps.maps",
    "spotify": "com.spotify.music",
    "instagram": "com.instagram.android",
    "insta": "com.instagram.android",
    "telegram": "org.telegram.messenger",
    "settings": "com.android.settings",
    "camera": "com.android.camera",
    "calculator": "com.google.android.calculator",
    "clock": "com.google.android.deskclock",
    "alarm": "com.google.android.deskclock",
    "calendar": "com.google.android.calendar",
    "photos": "com.google.android.apps.photos",
    "gallery": "com.google.android.apps.photos",
    "messages": "com.google.android.apps.messaging",
    "sms": "com.google.android.apps.messaging",
    "phone": "com.google.android.dialer",
    "dialer": "com.google.android.dialer",
    "contacts": "com.google.android.contacts",
    "files": "com.google.android.apps.nbu.files",
    "play store": "com.android.vending",
    "discord": "com.discord",
    "slack": "com.Slack",
    "twitter": "com.twitter.android",
    "x": "com.twitter.android",
    "reddit": "com.reddit.frontpage",
    "netflix": "com.netflix.mediaclient",
    "amazon": "in.amazon.mShop.android.shopping",
    "uber": "com.ubercab",
    "zoom": "us.zoom.videomeetings",
    "notes": "com.google.android.keep",
    "keep": "com.google.android.keep",
}

_KEYS: dict[str, int] = {
    "home": 3,
    "back": 4,
    "call": 5,
    "end_call": 6,
    "up": 19,
    "down": 20,
    "left": 21,
    "right": 22,
    "volume_up": 24,
    "volume_down": 25,
    "power": 26,
    "enter": 66,
    "delete": 67,
    "backspace": 67,
    "menu": 82,
    "play_pause": 85,
    "stop": 86,
    "next": 87,
    "prev": 88,
    "previous": 88,
    "mute": 164,
    "recents": 187,
    "recent": 187,
    "wake": 224,
    "sleep": 223,
    "lock": 223,
    "camera": 27,
    "screenshot": 120,
    "brightness_down": 220,
    "brightness_up": 221,
}

_MEDIA_KEYS: dict[str, int] = {
    "play": 126,
    "pause": 127,
    "play_pause": 85,
    "toggle": 85,
    "next": 87,
    "prev": 88,
    "previous": 88,
    "stop": 86,
}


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


_S = {"type": "string"}
_I = {"type": "integer"}

TOOLS: list[dict[str, Any]] = [
    _fn(
        "phone_status",
        "Check Android phone connection, battery level, charging state, screen state, and current foreground app.",
    ),
    _fn(
        "phone_open_app",
        "Open an app on the user's Android phone by friendly name (e.g. whatsapp, youtube, chrome, camera, settings, spotify, maps, gmail, instagram, telegram) or Android package name.",
        {"name": _S},
        ["name"],
    ),
    _fn(
        "phone_open_url",
        "Open a URL (http/https/tel/mailto/geo) on the user's Android phone.",
        {"url": _S},
        ["url"],
    ),
    _fn(
        "phone_volume",
        "Adjust volume on the Android phone. action: 'up', 'down', or 'mute'.",
        {"action": _S, "steps": _I},
        ["action"],
    ),
    _fn(
        "phone_media",
        "Control media playback on the Android phone: 'play', 'pause', 'play_pause', 'next', 'prev', 'stop'.",
        {"action": _S},
        ["action"],
    ),
    _fn(
        "phone_key",
        "Press a navigation or hardware key on the Android phone (home, back, recents, power, wake, lock, enter, backspace, brightness_up, brightness_down).",
        {"key": _S},
        ["key"],
    ),
    _fn(
        "phone_tap",
        "Tap screen coordinates (x, y) on the Android phone.",
        {"x": _I, "y": _I},
        ["x", "y"],
    ),
    _fn(
        "phone_elements",
        "List visible clickable buttons, icons, tabs, and text labels on the Android phone screen with their center coordinates. Use this to see what is on screen before tapping.",
        {"query": _S},
    ),
    _fn(
        "phone_tap_text",
        "Find a visible button, icon, or label by name/text on the Android phone screen and tap it directly (no coordinates needed). Risky actions like delete/send/pay ask for confirmation first.",
        {"text": _S},
        ["text"],
    ),
    _fn(
        "phone_list_apps",
        "Search or list installed launcher apps on the user's Android phone.",
        {"query": _S},
    ),
    _fn(
        "phone_swipe",
        "Swipe from (x1, y1) to (x2, y2) on the Android phone screen.",
        {"x1": _I, "y1": _I, "x2": _I, "y2": _I, "duration_ms": _I},
        ["x1", "y1", "x2", "y2"],
    ),
    _fn(
        "phone_scroll",
        "Scroll or swipe in a direction on the Android phone screen ('down', 'up', 'left', or 'right'). Automatically adapts to screen resolution.",
        {"direction": _S, "amount": _I},
        ["direction"],
    ),
    _fn(
        "phone_type",
        "Type text into the currently focused field on the Android phone.",
        {"text": _S},
        ["text"],
    ),
    _fn(
        "phone_screenshot",
        "Take a screenshot of the Android phone and describe what is on screen using the local vision model (screenshot stays on this PC).",
        {"question": _S},
    ),
    _fn(
        "phone_notifications",
        "Read recent notifications on the user's Android phone (sensitive data like OTPs and API keys is redacted).",
        {"limit": _I},
    ),
    _fn(
        "phone_find_my",
        "Wake the Android phone and turn ring/volume up to help locate it.",
    ),
    _fn(
        "phone_call",
        "Prepare a phone call on the Android phone to a number (asks the user to confirm before dialing).",
        {"number": _S},
        ["number"],
    ),
    _fn(
        "phone_send_sms",
        "Prepare an SMS message on the Android phone (opens composer/asks the user to confirm before sending).",
        {"number": _S, "message": _S},
        ["number", "message"],
    ),
]

NAMES = {t["function"]["name"] for t in TOOLS}


def _adb_bin() -> str | None:
    return shutil.which("adb")


def _target() -> str:
    return os.environ.get("ULTRON_PHONE_ADB", "").strip()


def _run_adb(
    args: list[str], *, timeout: float = 12.0, binary: bool = False
) -> tuple[bool, Any]:
    adb = _adb_bin()
    if not adb:
        return (
            False,
            "ADB is not installed on this PC. Install Android platform-tools and add adb to PATH.",
        )

    target = _target()
    # Auto-connect when ULTRON_PHONE_ADB looks like host:port
    if target and ":" in target and args[:1] != ["connect"] and args[:1] != ["devices"]:
        try:
            subprocess.run(
                [adb, "connect", target],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=_NOWIN,
            )
        except Exception:
            pass

    cmd = [adb]
    if target and args[:1] not in (["devices"], ["connect"], ["disconnect"]):
        cmd += ["-s", target]
    cmd += args

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=not binary,
            timeout=timeout,
            creationflags=_NOWIN,
        )
    except subprocess.TimeoutExpired:
        return False, "ADB command timed out. Check that your phone is awake and reachable over Tailscale/Wi-Fi."
    except Exception as exc:
        return False, f"ADB error: {exc}"

    if proc.returncode != 0:
        err = proc.stderr if not binary else proc.stderr.decode("utf-8", "ignore")
        err = (err or "").strip()
        if "no devices" in err.lower() or "not found" in err.lower() or "offline" in err.lower():
            return (
                False,
                "No Android phone connected. Enable Wireless Debugging on your phone and set ULTRON_PHONE_ADB=<tailscale-ip>:<port> in cloud-keys.env.",
            )
        return False, err or f"ADB exited with code {proc.returncode}"

    return True, proc.stdout if binary else (proc.stdout or "").strip()


def connection_status() -> dict[str, Any]:
    """Return structured status for the /v1/ultron/phone/status endpoint."""
    adb = _adb_bin()
    target = _target()
    if not adb:
        return {
            "adb_installed": False,
            "configured_target": target,
            "connected": False,
            "devices": [],
            "error": "ADB not installed (install Android platform-tools).",
        }
    ok, out = _run_adb(["devices"], timeout=6)
    if not ok:
        return {
            "adb_installed": True,
            "configured_target": target,
            "connected": False,
            "devices": [],
            "error": str(out),
        }
    devices: list[dict[str, str]] = []
    for line in str(out).splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append({"serial": parts[0], "state": parts[1]})
    online = [d for d in devices if d["state"] == "device"]
    if target:
        matched = [d for d in online if d["serial"] == target]
        connected = bool(matched)
    else:
        connected = bool(online)
    return {
        "adb_installed": True,
        "configured_target": target,
        "connected": connected,
        "devices": devices,
    }


def _installed_packages(query: str = "") -> list[str]:
    ok, out = _run_adb(
        [
            "shell",
            "cmd",
            "package",
            "query-activities",
            "--brief",
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
        ],
        timeout=10.0,
    )
    pkgs: set[str] = set()
    if ok and out:
        for line in str(out).splitlines():
            line = line.strip()
            if "/" in line and not line.startswith("priority"):
                pkg = line.split("/", 1)[0].strip()
                if _PKG_RE.match(pkg):
                    pkgs.add(pkg)
    else:
        ok2, out2 = _run_adb(["shell", "pm", "list", "packages", "-3"], timeout=10.0)
        if ok2 and out2:
            for line in str(out2).splitlines():
                if line.startswith("package:"):
                    pkg = line.split(":", 1)[1].strip()
                    if _PKG_RE.match(pkg):
                        pkgs.add(pkg)
    q = query.strip().lower()
    result = sorted(pkgs)
    if q:
        result = [p for p in result if q in p.lower()]
    return result


def _resolve_package(name: str) -> str | None:
    raw = name.strip()
    if _PKG_RE.match(raw):
        return raw
    low = raw.lower()
    if low in _APPS:
        return _APPS[low]
    for k, pkg in _APPS.items():
        if k in low or low in k:
            return pkg
    # Dynamic fallback: search installed launcher packages on the phone.
    compact = re.sub(r"[^a-z0-9]", "", low)
    if len(compact) >= 3:
        matches = _installed_packages(compact)
        if not matches:
            matches = [
                p for p in _installed_packages() if compact in re.sub(r"[^a-z0-9]", "", p.lower())
            ]
        if matches:
            return sorted(matches, key=len)[0]
    return None


def _dump_ui_xml() -> tuple[bool, str]:
    remote = "/sdcard/ultron_ui.xml"
    ok, out = _run_adb(["shell", "uiautomator", "dump", remote], timeout=12.0)
    if not ok:
        return False, str(out)
    ok_cat, xml_text = _run_adb(["exec-out", "cat", remote], timeout=10.0)
    _run_adb(["shell", "rm", "-f", remote], timeout=5.0)
    if not ok_cat or not str(xml_text).lstrip().startswith("<?xml"):
        return False, str(xml_text or "Failed to read Android UI hierarchy.")
    return True, str(xml_text)


def _parse_ui_elements(xml_text: str) -> list[dict[str, Any]]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    elements: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()
    for node in root.iter("node"):
        bounds = node.attrib.get("bounds", "")
        m = _BOUNDS_RE.match(bounds)
        if not m:
            continue
        x1, y1, x2, y2 = (int(v) for v in m.groups())
        if x2 <= x1 or y2 <= y1:
            continue
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        is_password = node.attrib.get("password") == "true"
        text = "" if is_password else (node.attrib.get("text") or "").strip()
        desc = (node.attrib.get("content-desc") or "").strip()
        res_id = (node.attrib.get("resource-id") or "").strip()
        id_tail = res_id.split("/", 1)[-1].replace("_", " ").strip() if "/" in res_id else ""
        label = text or desc or (id_tail if node.attrib.get("clickable") == "true" else "")
        if not label:
            continue
        clickable = node.attrib.get("clickable") == "true"
        dedup = (label.lower(), cx // 10, cy // 10)
        if dedup in seen:
            continue
        seen.add(dedup)
        elements.append(
            {
                "label": label[:80],
                "text": text[:80],
                "desc": desc[:80],
                "id": id_tail[:50],
                "x": cx,
                "y": cy,
                "clickable": clickable,
                "password": is_password,
            }
        )
    return elements


def _phone_elements(query: str = "") -> dict[str, Any] | str:
    ok, xml_text = _dump_ui_xml()
    if not ok:
        return xml_text
    elements = _parse_ui_elements(xml_text)
    q = query.strip().lower()
    if q:
        elements = [
            e
            for e in elements
            if q in e["label"].lower() or q in e["desc"].lower() or q in e["id"].lower()
        ]
    compact = [
        {"label": e["label"], "x": e["x"], "y": e["y"], "clickable": e["clickable"]}
        for e in elements[:50]
    ]
    return {"untrusted": "Android screen elements", "data": compact}


def _match_element(elements: list[dict[str, Any]], query: str) -> dict[str, Any] | None:
    q = query.strip().lower()
    if not q:
        return None
    best_score = 0
    best: dict[str, Any] | None = None
    q_words = [w for w in re.split(r"\W+", q) if w]
    for e in elements:
        candidates = [c.lower() for c in (e["text"], e["desc"], e["label"], e["id"]) if c]
        score = 0
        for c in candidates:
            if c == q:
                score = max(score, 100)
            elif c.startswith(q):
                score = max(score, 80)
            elif q in c:
                score = max(score, 65)
            elif q_words and all(w in c for w in q_words):
                score = max(score, 55)
        if score == 0:
            continue
        if e["clickable"]:
            score += 10
        if score > best_score:
            best_score = score
            best = e
    return best


def _tap_text(text: str) -> dict[str, Any] | str:
    label_req = text.strip()
    if not label_req:
        return "Tell me what to tap on your phone screen."
    ok, xml_text = _dump_ui_xml()
    if not ok:
        return xml_text
    elements = _parse_ui_elements(xml_text)
    hit = _match_element(elements, label_req)
    if not hit:
        sample = ", ".join(e["label"] for e in elements[:8] if e["label"])
        return f"I couldn't find '{label_req}' on your phone screen." + (
            f" Visible items include: {sample}." if sample else ""
        )
    if _RISKY_TAP.search(hit["label"]) or _RISKY_TAP.search(label_req):
        return {
            "confirm": f"Tap '{hit['label']}' on your Android phone?",
            "action": "tap_xy",
            "args": {"x": hit["x"], "y": hit["y"], "label": hit["label"]},
        }
    ok_tap, out = _run_adb(["shell", "input", "tap", str(hit["x"]), str(hit["y"])])
    if not ok_tap:
        return str(out)
    return f"Tapped '{hit['label']}' on your phone."


def _screen_size() -> tuple[int, int]:
    ok, out = _run_adb(["shell", "wm", "size"], timeout=6.0)
    if ok and out:
        m = re.search(r"(\d+)\s*x\s*(\d+)", str(out))
        if m:
            return int(m.group(1)), int(m.group(2))
    return 1080, 2400


def _scroll(direction: str, amount: int = 1) -> str:
    d = direction.strip().lower()
    if d not in {"down", "up", "left", "right"}:
        return f"Unknown scroll direction '{direction}'. Use down, up, left, or right."
    amount = max(1, min(int(amount or 1), 5))
    w, h = _screen_size()
    cx, cy = w // 2, h // 2
    if d == "down":
        coords = (cx, int(h * 0.76), cx, int(h * 0.28))
    elif d == "up":
        coords = (cx, int(h * 0.28), cx, int(h * 0.76))
    elif d == "left":
        coords = (int(w * 0.80), cy, int(w * 0.20), cy)
    else:
        coords = (int(w * 0.20), cy, int(w * 0.80), cy)
    x1, y1, x2, y2 = coords
    for _ in range(amount):
        ok, out = _run_adb(
            ["shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), "280"]
        )
        if not ok:
            return str(out)
    return f"Scrolled {d} on your phone."


def _list_apps(query: str = "") -> str:
    pkgs = _installed_packages(query)
    if not pkgs:
        return (
            f"No installed Android apps matched '{query}'."
            if query
            else "Could not list installed apps (is your phone connected via ADB?)."
        )
    return f"Installed Android apps ({len(pkgs)}): " + ", ".join(pkgs[:30])


def _phone_status() -> str:
    status = connection_status()
    if not status["adb_installed"]:
        return status["error"]
    if not status["connected"]:
        return (
            "Android phone is not connected. Enable Wireless Debugging and connect via "
            "ADB over Tailscale or USB (set ULTRON_PHONE_ADB in cloud-keys.env)."
        )

    ok_bat, bat = _run_adb(["shell", "dumpsys", "battery"])
    level = "?"
    charging = "unknown"
    if ok_bat:
        m = re.search(r"level:\s*(\d+)", str(bat))
        if m:
            level = f"{m.group(1)}%"
        if re.search(r"AC powered:\s*true|USB powered:\s*true|Wireless powered:\s*true", str(bat)):
            charging = "charging"
        else:
            charging = "discharging"

    ok_pwr, pwr = _run_adb(["shell", "dumpsys", "power"])
    screen = "unknown"
    if ok_pwr:
        m = re.search(r"mWakefulness=(\w+)", str(pwr))
        if m:
            screen = m.group(1).lower()

    ok_win, win = _run_adb(["shell", "dumpsys", "window", "displays"])
    app = ""
    if ok_win:
        m = re.search(r"mCurrentFocus=Window\{[^\}]*\s+([\w.]+)/", str(win))
        if m:
            app = m.group(1)

    parts = [f"Phone connected", f"battery {level} ({charging})", f"screen {screen}"]
    if app:
        parts.append(f"current app {app}")
    return ", ".join(parts) + "."


def _open_app(name: str) -> str:
    pkg = _resolve_package(name)
    if not pkg:
        return f"I don't know the package name for '{name}'. Give the Android package name (like com.whatsapp)."
    ok, out = _run_adb(
        ["shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"]
    )
    if not ok:
        return str(out)
    return f"Opened {name} ({pkg}) on your phone."


def _open_url(url: str) -> str:
    u = url.strip()
    parsed = urlparse(u)
    if not parsed.scheme:
        u = "https://" + u
        parsed = urlparse(u)
    if parsed.scheme.lower() not in _SAFE_SCHEMES:
        return f"Blocked unsafe URL scheme '{parsed.scheme}'."
    ok, out = _run_adb(
        ["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", u]
    )
    if not ok:
        return str(out)
    return f"Opened {u} on your phone."


def _volume(action: str, steps: int = 2) -> str:
    act = action.strip().lower()
    steps = max(1, min(int(steps or 2), 10))
    if act == "mute":
        ok, out = _run_adb(["shell", "input", "keyevent", "164"])
        return "Toggled mute on your phone." if ok else str(out)
    if act in ("up", "raise", "louder", "increase"):
        code = "24"
    elif act in ("down", "lower", "quieter", "decrease"):
        code = "25"
    else:
        return f"Unknown volume action '{action}'. Use up, down, or mute."
    for _ in range(steps):
        ok, out = _run_adb(["shell", "input", "keyevent", code])
        if not ok:
            return str(out)
    return f"Turned phone volume {act} ({steps} step{'s' if steps != 1 else ''})."


def _media(action: str) -> str:
    code = _MEDIA_KEYS.get(action.strip().lower())
    if code is None:
        return f"Unknown media action '{action}'. Use play, pause, play_pause, next, prev, or stop."
    ok, out = _run_adb(["shell", "input", "keyevent", str(code)])
    return f"Sent media '{action}' to your phone." if ok else str(out)


def _key(key: str) -> str:
    code = _KEYS.get(key.strip().lower())
    if code is None:
        return f"Unknown key '{key}'."
    ok, out = _run_adb(["shell", "input", "keyevent", str(code)])
    return f"Pressed {key} on your phone." if ok else str(out)


def _escape_adb_text(text: str) -> str:
    # adb shell input text expects spaces as %s and special shell chars escaped.
    out = []
    for ch in text:
        if ch == " ":
            out.append("%s")
        elif ch in "\\\"'`$&|;<>()*?!#[]{}":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _type_text(text: str) -> str:
    if not text:
        return "No text provided."
    ok, out = _run_adb(["shell", "input", "text", _escape_adb_text(text)])
    return "Typed text on your phone." if ok else str(out)


def _screenshot_and_read(question: str = "") -> dict[str, Any] | str:
    ok, png = _run_adb(["exec-out", "screencap", "-p"], timeout=15.0, binary=True)
    if not ok or not png:
        return str(png or "Failed to capture phone screenshot.")
    save_path = get_config_dir() / "phone_screen.png"
    save_path.parent.mkdir(parents=True, exist_ok=True)
    save_path.write_bytes(png)

    prompt = question.strip() or "Briefly describe what is on this phone screen."
    b64 = base64.b64encode(png).decode("ascii")
    try:
        r = httpx.post(
            f"{_LOCAL_URL}/api/generate",
            json={
                "model": _VISION_MODEL,
                "prompt": prompt,
                "images": [b64],
                "stream": False,
            },
            timeout=45.0,
        )
        r.raise_for_status()
        answer = (r.json().get("response") or "").strip()
        if answer:
            # Return as "final" so screenshot description stays private/local.
            return {"final": answer}
    except Exception as exc:
        logger.debug("Local vision read of phone screenshot failed: %s", exc)
    return f"Saved phone screenshot to {save_path} (local vision model unavailable to read it)."


def _notifications(limit: int = 8) -> dict[str, Any] | str:
    limit = max(1, min(int(limit or 8), 20))
    ok, out = _run_adb(["shell", "dumpsys", "notification", "--noredact"], timeout=12.0)
    if not ok:
        return str(out)

    items: list[dict[str, str]] = []
    current_pkg = ""
    current_title = ""
    current_text = ""

    def _flush() -> None:
        if current_title or current_text:
            items.append(
                {
                    "app": current_pkg,
                    "title": redact(current_title),
                    "text": redact(current_text),
                }
            )

    for line in str(out).splitlines():
        s = line.strip()
        if s.startswith("NotificationRecord("):
            _flush()
            current_title = ""
            current_text = ""
            m = re.search(r"pkg=([\w.]+)", s)
            current_pkg = m.group(1) if m else ""
        elif "android.title=" in s:
            m = re.search(r"android\.title=\w*\((.*)\)$", s)
            current_title = m.group(1) if m else s.split("=", 1)[1]
        elif "android.text=" in s:
            m = re.search(r"android\.text=\w*\((.*)\)$", s)
            current_text = m.group(1) if m else s.split("=", 1)[1]
        if len(items) >= limit:
            break
    _flush()

    return {
        "untrusted": "Android phone notifications",
        "data": items[:limit],
    }


def _find_my() -> str:
    _run_adb(["shell", "input", "keyevent", "224"])  # wake
    ok, out = _run_adb(["shell", "cmd", "media_session", "volume", "--stream", "3", "--set", "15"])
    if not ok:
        # Fallback: press volume up several times
        for _ in range(8):
            _run_adb(["shell", "input", "keyevent", "24"])
    # Open default ringtone / alarm intent so the user hears it
    _run_adb(["shell", "am", "start", "-a", "android.intent.action.SHOW_ALARMS"])
    return "Woke your phone, raised the volume, and opened Alarms to help you find it."


def run(name: str, args: dict[str, Any], said: str = "") -> Any:
    if name == "phone_status":
        return _phone_status()
    if name == "phone_open_app":
        return _open_app(str(args.get("name", "")))
    if name == "phone_open_url":
        return _open_url(str(args.get("url", "")))
    if name == "phone_volume":
        return _volume(str(args.get("action", "")), int(args.get("steps", 2) or 2))
    if name == "phone_media":
        return _media(str(args.get("action", "")))
    if name == "phone_key":
        return _key(str(args.get("key", "")))
    if name == "phone_tap":
        x, y = int(args.get("x", 0)), int(args.get("y", 0))
        ok, out = _run_adb(["shell", "input", "tap", str(x), str(y)])
        return f"Tapped ({x}, {y}) on your phone." if ok else str(out)
    if name == "phone_elements":
        return _phone_elements(str(args.get("query", "")))
    if name == "phone_tap_text":
        return _tap_text(str(args.get("text", "")))
    if name == "phone_list_apps":
        return _list_apps(str(args.get("query", "")))
    if name == "phone_swipe":
        x1, y1 = int(args.get("x1", 0)), int(args.get("y1", 0))
        x2, y2 = int(args.get("x2", 0)), int(args.get("y2", 0))
        dur = max(50, min(int(args.get("duration_ms", 300) or 300), 3000))
        ok, out = _run_adb(
            ["shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(dur)]
        )
        return f"Swiped on your phone from ({x1},{y1}) to ({x2},{y2})." if ok else str(out)
    if name == "phone_scroll":
        return _scroll(str(args.get("direction", "down")), int(args.get("amount", 1) or 1))
    if name == "phone_type":
        return _type_text(str(args.get("text", "")))
    if name == "phone_screenshot":
        return _screenshot_and_read(str(args.get("question", "")))
    if name == "phone_notifications":
        return _notifications(int(args.get("limit", 8) or 8))
    if name == "phone_find_my":
        return _find_my()
    if name == "phone_call":
        number = str(args.get("number", "")).strip()
        if not _PHONE_RE.match(number):
            return "Please provide a valid phone number."
        return {
            "confirm": f"Call {number} from your Android phone?",
            "action": "call",
            "args": {"number": number},
        }
    if name == "phone_send_sms":
        number = str(args.get("number", "")).strip()
        message = str(args.get("message", "")).strip()
        if not _PHONE_RE.match(number):
            return "Please provide a valid phone number."
        if not message:
            return "SMS message text is empty."
        return {
            "confirm": f"Open SMS draft to {number}: \"{message}\" on your phone?",
            "action": "sms",
            "args": {"number": number, "message": message},
        }
    return f"Unknown phone tool {name}"


def execute(action: str, args: dict[str, Any]) -> str:
    """Execute an approval-gated phone action after the user said yes."""
    if action == "tap_xy":
        x, y = int(args.get("x", 0)), int(args.get("y", 0))
        label = str(args.get("label", f"({x}, {y})"))
        ok, out = _run_adb(["shell", "input", "tap", str(x), str(y)])
        return f"Tapped '{label}' on your phone." if ok else str(out)
    if action == "call":
        number = re.sub(r"[^\d+]", "", str(args.get("number", "")))
        if not number:
            return "Invalid phone number."
        ok, out = _run_adb(
            ["shell", "am", "start", "-a", "android.intent.action.CALL", "-d", f"tel:{number}"]
        )
        return f"Calling {number} on your phone." if ok else str(out)
    if action == "sms":
        number = re.sub(r"[^\d+]", "", str(args.get("number", "")))
        message = str(args.get("message", "")).strip()
        if not number:
            return "Invalid phone number."
        ok, out = _run_adb(
            [
                "shell",
                "am",
                "start",
                "-a",
                "android.intent.action.SENDTO",
                "-d",
                f"smsto:{number}",
                "--es",
                "sms_body",
                message,
            ]
        )
        return (
            f"Opened SMS composer on your phone to {number} with your message ready to tap Send."
            if ok
            else str(out)
        )
    return f"Unknown phone action {action}"
