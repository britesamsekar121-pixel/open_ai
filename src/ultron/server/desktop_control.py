"""Ultron desktop control: real mouse clicks and key presses in any Windows app.

Ultron finds *where* to click with Windows UI Automation (the accessibility
tree screen readers use: every button's name and on-screen rectangle), then
moves the real mouse there and clicks, like a person would. That also works on
the browser's own prompts (e.g. Edge's "Open DevTools?") and native apps.

Safety (OWASP LLM06): clicking anything that sounds destructive or outbound
(delete, send, buy, install, ...) and risky key combos (Alt+F4, Shift+Delete,
...) are only *prepared* ({"confirm": ...}) and run after the user's "yes".
Password fields (flagged by Windows itself) are never typed into.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as w
import re
import time
from typing import Any, NamedTuple

import psutil

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "desktop_elements",
            "description": "List the buttons, links, menus and fields visible in a desktop app window (any app, incl. the browser's own prompts). Use before desktop_click.",
            "parameters": {
                "type": "object",
                "properties": {
                    "app": {
                        "type": "string",
                        "description": "App name, e.g. Edge, File Explorer, Settings, Notepad; empty = the active window",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_click",
            "description": "Really click (with the mouse) a button/link/menu item by its visible name in a desktop app window.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "app": {"type": "string"},
                    "double": {"type": "boolean"},
                    "right": {"type": "boolean"},
                },
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_type",
            "description": "Type text with the real keyboard into a field (by its name) or the focused field of a desktop app.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "field": {"type": "string"},
                    "app": {"type": "string"},
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_keys",
            "description": "Press a real key or shortcut in a desktop app, e.g. 'f12', 'ctrl+s', 'ctrl+shift+i', 'enter', 'alt+tab'.",
            "parameters": {
                "type": "object",
                "properties": {"keys": {"type": "string"}, "app": {"type": "string"}},
                "required": ["keys"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_scroll",
            "description": "Scroll the mouse wheel up, down, left, or right in the active (or named) Windows app window.",
            "parameters": {
                "type": "object",
                "properties": {
                    "direction": {
                        "type": "string",
                        "description": "up, down, left, or right (default: down).",
                    },
                    "amount": {
                        "type": "integer",
                        "description": "Number of scroll notches (1-20, default: 5).",
                    },
                    "app": {
                        "type": "string",
                        "description": "Optional app/window name to focus first; empty = active window.",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_click_xy",
            "description": "Click an exact screen coordinate (x, y) on the laptop when an icon or button has no accessibility label.",
            "parameters": {
                "type": "object",
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "double": {"type": "boolean"},
                    "right": {"type": "boolean"},
                },
                "required": ["x", "y"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "desktop_wait",
            "description": "Wait until a desktop app window (e.g. WhatsApp, Telegram, Chrome, Blender) is actually open and visible, then focus it. Always call this right after open_app when you need to interact with the app.",
            "parameters": {
                "type": "object",
                "properties": {
                    "app": {"type": "string"},
                    "timeout_s": {"type": "integer"},
                },
                "required": ["app"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "whatsapp_send",
            "description": (
                "Send a WhatsApp message to a contact by name using the installed Windows WhatsApp Desktop app. "
                "Automatically opens WhatsApp Desktop (or focuses it if already open), waits until it finishes loading, "
                "searches the contact name, opens the chat, types the message, and sends it. "
                "Asks the user to confirm once before sending."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "contact": {"type": "string", "description": "Contact or group name as shown in WhatsApp."},
                    "message": {"type": "string", "description": "Exact message text to send."},
                },
                "required": ["contact", "message"],
            },
        },
    },
]
NAMES = {t["function"]["name"] for t in TOOLS}

_RISKY = re.compile(
    r"\b(delete|remove|erase|format|uninstall|install|send|post|publish|submit|buy|pay|purchase|order|"
    r"transfer|empty recycle|reset|sign out|log ?out|shut ?down|restart|turn off|allow|grant|accept|agree)\b",
    re.I,
)
_RISKY_KEYS = {
    "alt+f4",
    "ctrl+w",
    "ctrl+shift+w",
    "shift+delete",
    "delete",
    "ctrl+shift+delete",
    "ctrl+alt+delete",
    "win+l",
}

_VK = {
    "ctrl": 0x11,
    "control": 0x11,
    "shift": 0x10,
    "alt": 0x12,
    "win": 0x5B,
    "enter": 0x0D,
    "return": 0x0D,
    "esc": 0x1B,
    "escape": 0x1B,
    "tab": 0x09,
    "space": 0x20,
    "backspace": 0x08,
    "delete": 0x2E,
    "del": 0x2E,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "pageup": 0x21,
    "pagedown": 0x22,
    "home": 0x24,
    "end": 0x23,
    "insert": 0x2D,
    "printscreen": 0x2C,
}
_VK.update({f"f{i}": 0x6F + i for i in range(1, 13)})

_user32 = ctypes.windll.user32
_kernel32 = ctypes.windll.kernel32


# -- real input --------------------------------------------------------------------


def focus(hwnd: int) -> bool:
    """Bring a window to the foreground reliably.

    Windows only lets the app that owns the foreground take focus. Attaching
    our thread's input to the foreground thread for a moment makes us part of
    that owner, so SetForegroundWindow is honoured (no Alt-key trick needed).
    """
    if _user32.IsIconic(hwnd):
        _user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    fg = _user32.GetForegroundWindow()
    if fg == hwnd:
        return True
    me = _kernel32.GetCurrentThreadId()
    fg_thread = _user32.GetWindowThreadProcessId(fg, None)
    target_thread = _user32.GetWindowThreadProcessId(hwnd, None)
    for t in {fg_thread, target_thread} - {me}:
        _user32.AttachThreadInput(me, t, True)
    try:
        _user32.BringWindowToTop(hwnd)
        _user32.SetForegroundWindow(hwnd)
        _user32.SetFocus(hwnd)
    finally:
        for t in {fg_thread, target_thread} - {me}:
            _user32.AttachThreadInput(me, t, False)
    time.sleep(0.15)
    if _user32.GetForegroundWindow() != hwnd:  # last resort: the Alt-tap unlock
        _user32.keybd_event(0x12, 0, 0, 0)
        _user32.keybd_event(0x12, 0, 2, 0)
        _user32.SetForegroundWindow(hwnd)
        time.sleep(0.15)
    return _user32.GetForegroundWindow() == hwnd


def press(combo: str) -> None:
    """Press e.g. 'f12', 'ctrl+shift+i' with real key events."""
    keys = [k.strip().lower() for k in combo.split("+") if k.strip()]
    vks = []
    for k in keys:
        if k in _VK:
            vks.append(_VK[k])
        elif len(k) == 1 and k.isalnum():
            vks.append(ord(k.upper()))
        else:
            raise ValueError(f"Unknown key: {k}")
    for vk in vks:
        _user32.keybd_event(vk, 0, 0, 0)
    for vk in reversed(vks):
        _user32.keybd_event(vk, 0, 2, 0)


def click_at(x: int, y: int, *, double: bool = False, right: bool = False) -> None:
    """Move the real mouse to screen point (x, y) and click."""
    down, up = (0x0008, 0x0010) if right else (0x0002, 0x0004)
    _user32.SetCursorPos(int(x), int(y))
    time.sleep(0.05)
    for _ in range(2 if double else 1):
        _user32.mouse_event(down, 0, 0, 0, 0)
        _user32.mouse_event(up, 0, 0, 0, 0)
        time.sleep(0.05)


def type_text(text: str) -> None:
    """Type any Unicode text with real key events (no clipboard involved)."""

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", w.WORD),
            ("wScan", w.WORD),
            ("dwFlags", w.DWORD),
            ("time", w.DWORD),
            ("dwExtraInfo", ctypes.POINTER(w.ULONG)),
        ]

    class _U(ctypes.Union):
        _fields_ = [("ki", KEYBDINPUT), ("pad", ctypes.c_byte * 32)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", w.DWORD), ("u", _U)]

    for ch in text:
        if ch == "\n":
            press("enter")
            continue
        for flags in (0x0004, 0x0004 | 0x0002):  # KEYEVENTF_UNICODE (+ KEYUP)
            inp = INPUT(type=1, u=_U(ki=KEYBDINPUT(0, ord(ch), flags, 0, None)))
            _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
        time.sleep(0.005)


# -- UI Automation -----------------------------------------------------------------


def _window(app: str) -> Any:
    """Top-level window for *app* (process or title match), or the active one."""
    import uiautomation as auto

    want = (app or "").lower().strip().removesuffix(".exe")
    if not want or want in {"active", "current", "this"}:
        return auto.ControlFromHandle(_user32.GetForegroundWindow())
    alias = {
        "edge": "msedge",
        "microsoft edge": "msedge",
        "chrome": "chrome",
        "file explorer": "explorer",
        "explorer": "explorer",
        "settings": "systemsettings",
        "vs code": "code",
        "vscode": "code",
        "calculator": "calculatorapp",
        "notepad": "notepad",
        "terminal": "windowsterminal",
        "whatsapp": "whatsapp",
        "telegram": "telegram",
        "spotify": "spotify",
        "discord": "discord",
        "blender": "blender",
    }.get(want, want)
    hwnd = _find_hwnd(want, alias)
    return auto.ControlFromHandle(hwnd) if hwnd else None


# Enumerating windows through UI Automation took ~4 s per call here; the plain
# Win32 window list is milliseconds. Matches remembered per app name.
_HWNDS: dict[str, int] = {}


_BROWSERS = {"chrome", "msedge", "firefox", "brave", "opera", "vivaldi"}


def _find_hwnd(want: str, alias: str) -> int | None:
    cached = _HWNDS.get(want)
    if cached and _user32.IsWindow(cached) and _user32.IsWindowVisible(cached):
        return cached
    fg = _user32.GetForegroundWindow()
    exes: dict[int, str] = {}
    native_best: list[int] = []
    any_best: list[int] = []
    want_browser = want in _BROWSERS or alias in _BROWSERS or any(
        b in want for b in ("chrome", "edge", "firefox", "browser")
    )

    @ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    def each(hwnd: int, _lp: int) -> bool:
        n = _user32.GetWindowTextLengthW(hwnd)
        if not n or not _user32.IsWindowVisible(hwnd):
            return True
        buf = ctypes.create_unicode_buffer(n + 1)
        _user32.GetWindowTextW(hwnd, buf, n + 1)
        title = buf.value.lower()
        pid = w.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value not in exes:
            try:
                exes[pid.value] = (
                    psutil.Process(pid.value).name().lower().removesuffix(".exe")
                )
            except psutil.Error:
                exes[pid.value] = ""
        exe = exes[pid.value]
        if exe == alias or (alias and alias in exe) or want in title:
            if not want_browser and exe in _BROWSERS:
                if not any_best or hwnd == fg:
                    any_best[:] = [hwnd]
            else:
                if not native_best or hwnd == fg or title == want:
                    native_best[:] = [hwnd]
        return True

    _user32.EnumWindows(each, 0)
    chosen = native_best[0] if native_best else (any_best[0] if any_best else None)
    if chosen:
        _HWNDS[want] = chosen
        return chosen
    return None


def _wait_for_app(app: str, timeout_s: float = 15.0) -> int | None:
    """Poll until the named app window is visible, returning its HWND or None."""
    want = (app or "").lower().strip().removesuffix(".exe")
    alias = {
        "edge": "msedge",
        "microsoft edge": "msedge",
        "chrome": "chrome",
        "file explorer": "explorer",
        "explorer": "explorer",
        "settings": "systemsettings",
        "vs code": "code",
        "vscode": "code",
        "calculator": "calculatorapp",
        "notepad": "notepad",
        "terminal": "windowsterminal",
        "whatsapp": "whatsapp",
        "telegram": "telegram",
        "spotify": "spotify",
        "discord": "discord",
        "blender": "blender",
    }.get(want, want)
    deadline = time.time() + max(1.0, min(timeout_s, 30.0))
    while time.time() < deadline:
        _HWNDS.pop(want, None)
        hwnd = _find_hwnd(want, alias)
        if hwnd and _user32.IsWindow(hwnd) and _user32.IsWindowVisible(hwnd):
            return hwnd
        time.sleep(0.4)
    return None


_CLICKABLE = {
    "ButtonControl",
    "HyperlinkControl",
    "MenuItemControl",
    "TabItemControl",
    "ListItemControl",
    "CheckBoxControl",
    "RadioButtonControl",
    "TreeItemControl",
    "SplitButtonControl",
    "EditControl",
    "ComboBoxControl",
    "DocumentControl",
}


class _El(NamedTuple):
    name: str
    type: str
    x: int  # screen point to click (centre of the control)
    y: int
    password: bool


# Walking a window's accessibility tree over COM is slow (seconds for big
# apps), so each window is scanned once into plain data and reused for 15 s.
# ponytail: positions can go stale if the window moves within that window of
# time; a name that isn't found triggers one fresh scan.
_CACHE: dict[int, tuple[float, list[_El]]] = {}
_TTL_S = 15


def _snapshot(win: Any, fresh: bool = False) -> list[_El]:
    import uiautomation as auto

    hwnd, now = win.NativeWindowHandle, time.monotonic()
    hit = _CACHE.get(hwnd)
    if hit and not fresh and now - hit[0] < _TTL_S:
        return hit[1]
    els: list[_El] = []
    try:
        for ctrl, _depth in auto.WalkControl(win, maxDepth=25):
            try:
                ctype = ctrl.ControlTypeName
                if ctype not in _CLICKABLE:
                    continue
                cname = ctrl.Name
                if not cname:
                    continue
                r = ctrl.BoundingRectangle
                if r.right <= r.left or r.bottom <= r.top or ctrl.IsOffscreen:
                    continue
                kind = ctype.removesuffix("Control")
                els.append(
                    _El(
                        cname,
                        kind,
                        (r.left + r.right) // 2,
                        (r.top + r.bottom) // 2,
                        kind == "Edit" and bool(getattr(ctrl, "IsPassword", False)),
                    )
                )
            except Exception:
                # WebView2 / Electron DOM nodes frequently vanish mid-walk (COM -2147220991).
                continue
            if len(els) >= 400:
                break
    except Exception:
        # WalkControl itself can raise COMError if the window redraws/closes mid-scan.
        pass
    _CACHE[hwnd] = (now, els)
    return els


def _elements(win: Any, limit: int = 80) -> list[_El]:
    return _snapshot(win, fresh=True)[:limit]


def _find(win: Any, name: str) -> _El | None:
    want = name.lower().strip()
    for fresh in (False, True):
        exact = partial = None
        for el in _snapshot(win, fresh=fresh):
            label = el.name.lower().strip()
            if label == want:
                exact = el
                break
            if partial is None and want in label:
                partial = el
        if exact or partial:
            return exact or partial
    return None


# -- tools -------------------------------------------------------------------------


def run(name: str, args: dict[str, Any], said: str) -> Any:
    if name == "whatsapp_send":
        contact = str(args.get("contact", "") or "").strip()
        message = str(args.get("message", "") or "").strip()
        if not contact:
            return "Please tell me which WhatsApp contact to message."
        if not message:
            return f"Please tell me what message to send to {contact}."
        return {
            "confirm": f"Send WhatsApp message to '{contact}': \"{message}\" using WhatsApp Desktop?",
            "action": "whatsapp_send",
            "args": {"contact": contact, "message": message},
        }

    if name == "desktop_wait":
        app_name = str(args.get("app", "") or "").strip()
        timeout_s = max(1, min(int(args.get("timeout_s", 15) or 15), 30))
        if not app_name:
            return "Tell me which app to wait for."
        hwnd = _wait_for_app(app_name, float(timeout_s))
        if not hwnd:
            return f"Waited {timeout_s}s, but no visible window for '{app_name}' appeared."
        focus(hwnd)
        return f"'{app_name}' is now open and focused."

    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        app = str(args.get("app", "") or "")
        if name == "desktop_keys":
            combo = str(args.get("keys", "")).strip().lower().replace(" ", "")
            if combo in _RISKY_KEYS:
                return {
                    "confirm": f"I'm about to press {combo} in {app or 'the active window'}. That can close or delete "
                    "things. Say yes to press it, or cancel.",
                    "action": "keys",
                    "args": {"keys": combo, "app": app},
                }
            return execute("keys", {"keys": combo, "app": app})

        win = _window(app)
        if win is None:
            return f"I can't see a window for {app}. Is it open?"

        if name == "desktop_elements":
            items = [{"name": e.name[:60], "type": e.type} for e in _elements(win)]
            return {
                "page": {"window": win.Name, "elements": items}
            }  # untrusted, like a web page

        if name == "desktop_click":
            target = str(args.get("name", "")).strip()[:100]
            ctrl = _find(win, target) if target else None
            if ctrl is None:
                return f"I couldn't find “{target}” in {win.Name}. Try desktop_elements to see what's there."
            payload = {
                "name": target,
                "app": app,
                "double": bool(args.get("double")),
                "right": bool(args.get("right")),
            }
            if _RISKY.search(ctrl.name or target):
                return {
                    "confirm": f"I'm about to click “{ctrl.name}” in {win.Name}. That may delete, send, buy, install "
                    "or change something. Say yes to click it, or cancel.",
                    "action": "click",
                    "args": payload,
                }
            return execute("click", payload)

        if name == "desktop_type":
            text, field = (
                str(args.get("text", ""))[:2000],
                str(args.get("field", "") or "").strip(),
            )
            if re.search(r"pass(word|code)|\bpin\b|otp|cvv|card number", field, re.I):
                return "I don't type passwords, PINs, codes or card numbers. Please type that yourself."
            if field:
                ctrl = _find(win, field)
                if ctrl is None:
                    return f"I couldn't find a field called {field} in {win.Name}."
                if ctrl.password:
                    return "That's a password field, so I won't type into it. Please type it yourself."
                focus(win.NativeWindowHandle)
                click_at(ctrl.x, ctrl.y)
            elif not focus(win.NativeWindowHandle):
                return f"Windows wouldn't let me focus {win.Name}."
            focused = auto.GetFocusedControl()
            if focused is not None and getattr(focused, "IsPassword", False):
                return "The focused field is a password field, so I won't type into it."
            type_text(text)
            return f"Typed into {field or win.Name}."

        if name == "desktop_scroll":
            direction = str(args.get("direction", "down") or "down").strip().lower()
            amount = max(1, min(int(args.get("amount", 5) or 5), 20))
            if direction not in {"up", "down", "left", "right"}:
                return f"Unknown scroll direction '{direction}'. Use up, down, left, or right."
            focus(win.NativeWindowHandle)
            # Scroll at the center of the target window so the right pane receives the wheel event.
            try:
                rect = win.BoundingRectangle
                cx = (rect.left + rect.right) // 2
                cy = (rect.top + rect.bottom) // 2
                if rect.right > rect.left and rect.bottom > rect.top:
                    _user32.SetCursorPos(cx, cy)
            except Exception:
                pass
            time.sleep(0.05)
            mouse_wheel = 0x0800
            mouse_hwheel = 0x1000
            flag = mouse_wheel if direction in {"up", "down"} else mouse_hwheel
            step = 120 if direction in {"up", "right"} else -120
            for _ in range(amount):
                _user32.mouse_event(flag, 0, 0, step, 0)
                time.sleep(0.025)
            return f"Scrolled {direction} in {win.Name}."

        if name == "desktop_click_xy":
            sw = max(1, _user32.GetSystemMetrics(0))
            sh = max(1, _user32.GetSystemMetrics(1))
            x = max(0, min(int(args.get("x", 0)), sw - 1))
            y = max(0, min(int(args.get("y", 0)), sh - 1))
            click_at(
                x,
                y,
                double=bool(args.get("double", False)),
                right=bool(args.get("right", False)),
            )
            return f"Clicked screen position ({x}, {y})."

    return f"Unknown desktop tool {name}"


def execute(action: str, args: dict[str, Any]) -> str:
    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        win = _window(args.get("app", ""))
        if action == "whatsapp_send":
            from ultron.server import pc_control

            contact = str(args.get("contact", "") or "").strip()
            message = str(args.get("message", "") or "").strip()
            if not contact or not message:
                return "Missing contact name or message text."

            # 1. Focus existing WhatsApp Desktop window, or launch it and wait.
            _HWNDS.pop("whatsapp", None)
            hwnd = _find_hwnd("whatsapp", "whatsapp")
            if not hwnd:
                res = pc_control.run("open_app", {"name": "WhatsApp"}, "open whatsapp")
                if "couldn't find" in str(res).lower():
                    return str(res)
                hwnd = _wait_for_app("whatsapp", 15.0)
            if not hwnd:
                return (
                    "I launched WhatsApp Desktop, but its window didn't appear within 15 seconds. "
                    "Please make sure WhatsApp Desktop is unlocked and try again."
                )

            win = auto.ControlFromHandle(hwnd)
            if not focus(hwnd):
                return "Windows wouldn't let me bring WhatsApp Desktop to the foreground. Click WhatsApp once and tell me to retry."
            time.sleep(0.9)
            _CACHE.pop(hwnd, None)
            win = auto.ControlFromHandle(hwnd)

            # Determine window midpoint so we distinguish left chat list vs right message pane.
            wr = win.BoundingRectangle if win is not None else None
            if wr is not None and wr.right > wr.left:
                mid_x = (wr.left + wr.right) // 2
                left_third_x = wr.left + (wr.right - wr.left) // 4
            else:
                mid_x = 600
                left_third_x = 260

            # 2. Focus search box directly (WebView2 WhatsApp Desktop ignores Ctrl+F in some builds).
            search_clicked = False
            if win is not None:
                for label in ("Search or start a new chat", "Search", "Start a new chat"):
                    sbox = _find(win, label)
                    if sbox is not None and sbox.x < mid_x:
                        focus(hwnd)
                        click_at(sbox.x, sbox.y)
                        search_clicked = True
                        break
            if not search_clicked:
                press("ctrl+f")
                time.sleep(0.2)
            time.sleep(0.25)
            press("ctrl+a")
            press("backspace")
            time.sleep(0.15)
            type_text(contact)
            time.sleep(1.3)

            # 3. Select matching chat from a FRESH snapshot (ignore the search box itself).
            _CACHE.pop(hwnd, None)
            picked = False
            want_c = contact.lower()
            if win is not None:
                fresh_els = _snapshot(win, fresh=True)
                candidates = [
                    e
                    for e in fresh_els
                    if e.x < mid_x
                    and e.type != "Edit"
                    and want_c in e.name.lower()
                ]
                if not candidates:
                    # Fallback: any non-edit element containing the contact name
                    candidates = [
                        e
                        for e in fresh_els
                        if e.type != "Edit" and want_c in e.name.lower()
                    ]
                if candidates:
                    row = candidates[0]
                    focus(hwnd)
                    click_at(row.x, row.y)
                    picked = True
            if not picked and search_clicked:
                press("down")
                time.sleep(0.25)
                press("enter")
                picked = True
            if not picked:
                return (
                    f"I brought WhatsApp Desktop to the front, but couldn't focus the search box "
                    f"or find '{contact}' — so I did NOT send the message. Click WhatsApp's search bar "
                    f"once or open '{contact}'s chat and ask me to retry."
                )
            time.sleep(0.85)

            # 4. Verify message composer actually appeared before typing & pressing Enter.
            _CACHE.pop(hwnd, None)
            box = None
            if win is not None:
                fresh_els = _snapshot(win, fresh=True)
                for label in ("type a message", "write a message", "message"):
                    hit = next(
                        (
                            e
                            for e in fresh_els
                            if e.x >= left_third_x
                            and e.type in ("Edit", "Document")
                            and label in e.name.lower()
                        ),
                        None,
                    )
                    if hit is not None:
                        box = hit
                        break
                if box is None:
                    # Fallback: bottom-most right-pane Edit control
                    edits = [
                        e
                        for e in fresh_els
                        if e.x >= left_third_x
                        and e.type in ("Edit", "Document")
                        and not e.password
                    ]
                    if edits:
                        box = max(edits, key=lambda e: e.y)
            if box is None:
                return (
                    f"I opened WhatsApp Desktop and searched for '{contact}', but couldn't confirm "
                    f"that the message box opened — so I did NOT press send. Please make sure "
                    f"'{contact}'s chat is open and try again."
                )
            focus(hwnd)
            click_at(box.x, box.y)
            time.sleep(0.2)
            type_text(message)
            time.sleep(0.25)
            press("enter")
            return f"Opened WhatsApp Desktop, selected '{contact}', and sent \"{message}\"."
        if action == "keys":
            if win is not None and not focus(win.NativeWindowHandle):
                return f"Windows wouldn't let me focus {win.Name}."
            press(args["keys"])
            return f"Pressed {args['keys']}" + (
                f" in {win.Name}." if win is not None else "."
            )
        if action == "click":
            if win is None:
                return "That window is gone."
            ctrl = _find(win, args["name"])
            if ctrl is None:
                return f"“{args['name']}” is no longer there."
            focus(win.NativeWindowHandle)
            click_at(
                ctrl.x,
                ctrl.y,
                double=args.get("double", False),
                right=args.get("right", False),
            )
            return f"Clicked “{ctrl.name}” in {win.Name}."
    return f"Unknown desktop action {action}"


if __name__ == "__main__":  # read-only self-check: what's in the active window?
    import uiautomation as auto

    with auto.UIAutomationInitializerInThread():
        win = _window("")
        print("active window:", win.Name if win else None)
        print([e.name for e in _elements(win, 15)] if win else [])
        print(
            "press parse:",
            [k for k in ("f12", "ctrl+shift+i", "alt+f4")],
            "risky alt+f4:",
            "alt+f4" in _RISKY_KEYS,
        )
