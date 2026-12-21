"""Ultron Unity Engine control: manage projects, write C# scripts, import Blender models, and build.

Same interface as blender_control / pc_control / phone_control:
    TOOLS, NAMES, run(name, args, said) and execute(action, args).

Auto-detects Unity Editors in:
    ULTRON_UNITY_PATH, PATH, or C:\\Program Files\\Unity\\Hub\\Editor\\*\\Editor\\Unity.exe.

Disable with ULTRON_DISABLE_UNITY=1.

Safety model (OWASP LLM06):
- Script writing is restricted strictly to <project>/Assets/ (no path traversal)
  and rejects clearly dangerous APIs (Process.Start, File.Delete, System.Net).
- Model imports only copy from ~/Documents/UltronBlender into <project>/Assets/.
- Builds (unity_build) ask for explicit user confirmation before running.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_]+")
_ALLOWED_MODEL_EXTS = {".glb", ".gltf", ".fbx", ".obj", ".stl", ".blend"}
_DANGEROUS_CS = re.compile(
    r"\b(System\.Diagnostics\.Process|Process\.Start|Directory\.Delete|File\.Delete|System\.Net\.WebClient|HttpClient|Socket)\b"
)

_TEMPLATES: dict[str, str] = {
    "player_controller": """using UnityEngine;

[RequireComponent(typeof(CharacterController))]
public class {cls} : MonoBehaviour
{{
    public float moveSpeed = 6f;
    public float jumpHeight = 1.5f;
    public float gravity = -19.62f;

    private CharacterController _cc;
    private Vector3 _velocity;

    void Awake() => _cc = GetComponent<CharacterController>();

    void Update()
    {{
        bool grounded = _cc.isGrounded;
        if (grounded && _velocity.y < 0f) _velocity.y = -2f;

        float h = Input.GetAxis("Horizontal");
        float v = Input.GetAxis("Vertical");
        Vector3 move = (transform.right * h + transform.forward * v).normalized;
        _cc.Move(move * moveSpeed * Time.deltaTime);

        if (Input.GetButtonDown("Jump") && grounded)
            _velocity.y = Mathf.Sqrt(jumpHeight * -2f * gravity);

        _velocity.y += gravity * Time.deltaTime;
        _cc.Move(_velocity * Time.deltaTime);
    }}
}}
""",
    "camera_follow": """using UnityEngine;

public class {cls} : MonoBehaviour
{{
    public Transform target;
    public Vector3 offset = new Vector3(0f, 5f, -8f);
    public float smoothSpeed = 8f;

    void LateUpdate()
    {{
        if (target == null) return;
        Vector3 desired = target.position + offset;
        transform.position = Vector3.Lerp(transform.position, desired, smoothSpeed * Time.deltaTime);
        transform.LookAt(target.position + Vector3.up * 1.2f);
    }}
}}
""",
    "rotator": """using UnityEngine;

public class {cls} : MonoBehaviour
{{
    public Vector3 degreesPerSecond = new Vector3(0f, 60f, 0f);

    void Update() => transform.Rotate(degreesPerSecond * Time.deltaTime);
}}
""",
    "health_system": """using UnityEngine;
using UnityEngine.Events;

public class {cls} : MonoBehaviour
{{
    public float maxHealth = 100f;
    public float currentHealth;
    public UnityEvent onDeath;

    void Awake() => currentHealth = maxHealth;

    public void TakeDamage(float amount)
    {{
        if (currentHealth <= 0f) return;
        currentHealth = Mathf.Max(0f, currentHealth - amount);
        if (currentHealth <= 0f) onDeath?.Invoke();
    }}

    public void Heal(float amount) => currentHealth = Mathf.Min(maxHealth, currentHealth + amount);
}}
""",
    "enemy_ai": """using UnityEngine;

public class {cls} : MonoBehaviour
{{
    public Transform target;
    public float detectRange = 12f;
    public float stopDistance = 1.8f;
    public float moveSpeed = 3.5f;

    void Update()
    {{
        if (target == null) return;
        float dist = Vector3.Distance(transform.position, target.position);
        if (dist > detectRange || dist <= stopDistance) return;
        Vector3 dir = (target.position - transform.position);
        dir.y = 0f;
        if (dir.sqrMagnitude > 0.001f)
        {{
            transform.rotation = Quaternion.Slerp(transform.rotation, Quaternion.LookRotation(dir), 8f * Time.deltaTime);
            transform.position += dir.normalized * moveSpeed * Time.deltaTime;
        }}
    }}
}}
""",
    "spawner": """using UnityEngine;

public class {cls} : MonoBehaviour
{{
    public GameObject prefab;
    public float interval = 2.5f;
    public int maxCount = 10;

    private float _timer;
    private int _spawned;

    void Update()
    {{
        if (prefab == null || _spawned >= maxCount) return;
        _timer += Time.deltaTime;
        if (_timer >= interval)
        {{
            _timer = 0f;
            Instantiate(prefab, transform.position, transform.rotation);
            _spawned++;
        }}
    }}
}}
""",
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
_B = {"type": "boolean"}

TOOLS: list[dict[str, Any]] = [
    _fn(
        "unity_status",
        "Check installed Unity Editor versions, path, and discovered Unity projects on this PC.",
    ),
    _fn(
        "unity_open_project",
        "Open a Unity project (by name or full path) in the Unity Editor GUI.",
        {"project": _S},
        ["project"],
    ),
    _fn(
        "unity_create_project",
        "Create a new Unity project (headless) in ~/Documents/UnityProjects (or custom folder) and optionally open it.",
        {"name": _S, "folder": _S, "open_in_unity": _B},
        ["name"],
    ),
    _fn(
        "unity_create_script",
        (
            "Create a C# MonoBehaviour script inside a Unity project's Assets folder. "
            "Supports built-in templates (" + ", ".join(_TEMPLATES) + ") or custom C# code."
        ),
        {
            "project": _S,
            "name": {"type": "string", "description": "C# class/file name without .cs."},
            "template": {"type": "string", "description": "Optional template name."},
            "code": {"type": "string", "description": "Optional custom C# script code."},
            "folder": {"type": "string", "description": "Subfolder under Assets/ (default: Scripts)."},
        },
        ["project", "name"],
    ),
    _fn(
        "unity_import_model",
        "Import a 3D model created by Blender (from ~/Documents/UltronBlender) straight into a Unity project's Assets/Models folder.",
        {
            "project": _S,
            "model_file": {"type": "string", "description": "Filename in UltronBlender (e.g. dragon.glb or smoke_reactor.glb)."},
            "folder": {"type": "string", "description": "Subfolder under Assets/ (default: Models)."},
        },
        ["project", "model_file"],
    ),
    _fn(
        "unity_list_assets",
        "List C# scripts and 3D models inside a Unity project's Assets folder.",
        {"project": _S},
        ["project"],
    ),
    _fn(
        "unity_build",
        "Build a Unity project in batch mode (asks the user to confirm first).",
        {
            "project": _S,
            "target": {"type": "string", "description": "Win64 (default) or Android."},
        },
        ["project"],
    ),
]

NAMES = {t["function"]["name"] for t in TOOLS}


def _find_editors() -> list[Path]:
    found: list[Path] = []
    env_p = os.environ.get("ULTRON_UNITY_PATH", "").strip()
    if env_p and Path(env_p).is_file():
        found.append(Path(env_p))
    base = Path(r"C:\Program Files\Unity\Hub\Editor")
    if base.is_dir():
        for exe in sorted(base.glob("*/Editor/Unity.exe"), key=lambda p: p.parent.parent.name, reverse=True):
            if exe not in found:
                found.append(exe)
    return found


def _default_editor() -> Path | None:
    eds = _find_editors()
    return eds[0] if eds else None


def _is_unity_project(p: Path) -> bool:
    return p.is_dir() and (p / "Assets").is_dir() and (p / "ProjectSettings").is_dir()


def _discover_projects() -> list[Path]:
    roots: list[Path] = []
    custom = os.environ.get("ULTRON_UNITY_PROJECTS_DIR", "").strip()
    if custom:
        roots.append(Path(custom))
    home = Path.home()
    roots += [
        home / "Documents" / "UnityProjects",
        home / "UnityProjects",
        home / "Documents",
        home / "Desktop",
        home,
        Path("D:/"),
        Path("D:/project"),
    ]
    seen: set[Path] = set()
    found: list[Path] = []
    for root in roots:
        try:
            if not root.is_dir():
                continue
            for child in root.iterdir():
                try:
                    if not child.is_dir() or child.name.startswith("."):
                        continue
                    if _is_unity_project(child):
                        rp = child.resolve()
                        if rp not in seen:
                            seen.add(rp)
                            found.append(rp)
                except OSError:
                    continue
        except OSError:
            continue
    return found[:25]


def _resolve_project(project: str) -> Path | None:
    raw = (project or "").strip()
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute() and _is_unity_project(p):
        return p.resolve()
    low = raw.lower()
    projs = _discover_projects()
    for pr in projs:
        if pr.name.lower() == low:
            return pr
    for pr in projs:
        if low in pr.name.lower():
            return pr
    return None


def _editor_for_project(project_dir: Path) -> Path | None:
    ver_file = project_dir / "ProjectSettings" / "ProjectVersion.txt"
    editors = _find_editors()
    if ver_file.is_file() and editors:
        try:
            txt = ver_file.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"m_EditorVersion:\s*([^\s]+)", txt)
            if m:
                want = m.group(1)
                for ed in editors:
                    if ed.parent.parent.name == want:
                        return ed
        except OSError:
            pass
    return editors[0] if editors else None


def _blender_dir() -> Path:
    custom = os.environ.get("ULTRON_BLENDER_DIR", "").strip()
    return Path(custom) if custom else (Path.home() / "Documents" / "UltronBlender")


def _safe_class_name(name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("", (name or "").removesuffix(".cs").strip())
    if not cleaned:
        return "NewUltronScript"
    if cleaned[0].isdigit():
        cleaned = "Ultron" + cleaned
    return cleaned[:50]


def _status() -> str:
    eds = _find_editors()
    if not eds:
        return "No Unity Editor found in C:\\Program Files\\Unity\\Hub\\Editor. Set ULTRON_UNITY_PATH if installed elsewhere."
    versions = ", ".join(e.parent.parent.name for e in eds)
    projs = _discover_projects()
    proj_str = ", ".join(p.name for p in projs[:10]) if projs else "none found yet"
    return f"Unity Editors installed: {versions} (default: {eds[0]}). Projects found: {proj_str}."


def _open_project(project: str) -> str:
    pdir = _resolve_project(project)
    if not pdir:
        return f"Couldn't find Unity project '{project}'. Run unity_status to see available projects or pass a full path."
    editor = _editor_for_project(pdir)
    if not editor:
        return "No Unity Editor executable found."
    subprocess.Popen([str(editor), "-projectPath", str(pdir)], creationflags=_NOWIN)
    return f"Opening Unity project '{pdir.name}' in Unity {editor.parent.parent.name}."


def _create_project(name: str, folder: str = "", open_in_unity: bool = True) -> str:
    editor = _default_editor()
    if not editor:
        return "No Unity Editor found on this PC."
    safe = _SAFE_NAME_RE.sub("_", (name or "").strip()).strip("_")[:50]
    if not safe:
        return "Please provide a valid project name."
    base = Path(folder) if folder.strip() else (Path.home() / "Documents" / "UnityProjects")
    target = (base / safe).resolve()
    if target.exists():
        return f"Folder '{target}' already exists."
    base.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            [str(editor), "-batchmode", "-quit", "-createProject", str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            creationflags=_NOWIN,
        )
    except subprocess.TimeoutExpired:
        return "Unity project creation timed out."
    if proc.returncode != 0:
        return f"Unity exited with code {proc.returncode}: {(proc.stderr or proc.stdout or '')[-300:]}"
    if open_in_unity:
        subprocess.Popen([str(editor), "-projectPath", str(target)], creationflags=_NOWIN)
        return f"Created Unity project '{safe}' at {target} and opened it in Unity {editor.parent.parent.name}."
    return f"Created Unity project '{safe}' at {target}."


def _create_script(args: dict[str, Any]) -> str:
    pdir = _resolve_project(str(args.get("project", "")))
    if not pdir:
        return f"Couldn't find Unity project '{args.get('project', '')}'."
    cls = _safe_class_name(str(args.get("name", "")))
    template = str(args.get("template", "") or "").strip().lower().replace(" ", "_")
    code = str(args.get("code", "") or "").strip()
    if not code:
        if template in _TEMPLATES:
            code = _TEMPLATES[template].format(cls=cls)
        else:
            code = (
                f"using UnityEngine;\n\npublic class {cls} : MonoBehaviour\n{{\n"
                f"    void Start()\n    {{\n    }}\n\n    void Update()\n    {{\n    }}\n}}\n"
            )
    hit = _DANGEROUS_CS.search(code)
    if hit:
        return f"Blocked unsafe C# API '{hit.group(1)}' in script."

    sub = re.sub(r"[^a-zA-Z0-9_/-]+", "_", str(args.get("folder", "Scripts") or "Scripts")).strip("/\\")
    assets = (pdir / "Assets").resolve()
    dest_dir = (assets / sub).resolve()
    if assets not in dest_dir.parents and dest_dir != assets:
        return "Script folder must stay inside the project's Assets directory."
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{cls}.cs"
    dest.write_text(code, encoding="utf-8")
    return f"Created C# script {dest.relative_to(pdir)} in '{pdir.name}'."


def _import_model(args: dict[str, Any]) -> str:
    pdir = _resolve_project(str(args.get("project", "")))
    if not pdir:
        return f"Couldn't find Unity project '{args.get('project', '')}'."
    raw_file = str(args.get("model_file", "") or "").strip()
    bdir = _blender_dir().resolve()
    src = (bdir / Path(raw_file).name).resolve()
    if bdir not in src.parents or not src.is_file():
        return f"Model '{raw_file}' not found in {bdir}."
    if src.suffix.lower() not in _ALLOWED_MODEL_EXTS:
        return f"Unsupported model format '{src.suffix}'."
    sub = re.sub(r"[^a-zA-Z0-9_/-]+", "_", str(args.get("folder", "Models") or "Models")).strip("/\\")
    assets = (pdir / "Assets").resolve()
    dest_dir = (assets / sub).resolve()
    if assets not in dest_dir.parents and dest_dir != assets:
        return "Model folder must stay inside Assets."
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    shutil.copy2(src, dest)
    return f"Imported {src.name} into '{pdir.name}' at {dest.relative_to(pdir)}."


def _list_assets(project: str) -> str:
    pdir = _resolve_project(project)
    if not pdir:
        return f"Couldn't find Unity project '{project}'."
    assets = pdir / "Assets"
    scripts = sorted(p.relative_to(pdir).as_posix() for p in assets.rglob("*.cs"))[:25]
    models = sorted(
        p.relative_to(pdir).as_posix()
        for p in assets.rglob("*")
        if p.is_file() and p.suffix.lower() in _ALLOWED_MODEL_EXTS
    )[:25]
    parts = [f"Project '{pdir.name}':"]
    parts.append("Scripts: " + (", ".join(scripts) if scripts else "none"))
    parts.append("Models: " + (", ".join(models) if models else "none"))
    return " | ".join(parts)


def run(name: str, args: dict[str, Any], said: str = "") -> Any:
    if name == "unity_status":
        return _status()
    if name == "unity_open_project":
        return _open_project(str(args.get("project", "")))
    if name == "unity_create_project":
        return _create_project(
            str(args.get("name", "")),
            str(args.get("folder", "") or ""),
            bool(args.get("open_in_unity", True)),
        )
    if name == "unity_create_script":
        return _create_script(args)
    if name == "unity_import_model":
        return _import_model(args)
    if name == "unity_list_assets":
        return _list_assets(str(args.get("project", "")))
    if name == "unity_build":
        project = str(args.get("project", "") or "").strip()
        target = str(args.get("target", "Win64") or "Win64").strip()
        pdir = _resolve_project(project)
        if not pdir:
            return f"Couldn't find Unity project '{project}'."
        return {
            "confirm": f"Run a headless {target} build for Unity project '{pdir.name}'?",
            "action": "build",
            "args": {"project": str(pdir), "target": target},
        }
    return f"Unknown Unity tool {name}"


def execute(action: str, args: dict[str, Any]) -> str:
    if action == "build":
        pdir = _resolve_project(str(args.get("project", "")))
        if not pdir:
            return "Unity project not found."
        editor = _editor_for_project(pdir)
        if not editor:
            return "No Unity Editor found."
        target = str(args.get("target", "Win64") or "Win64").strip()
        out_dir = pdir / "Builds" / target
        out_dir.mkdir(parents=True, exist_ok=True)
        out_bin = out_dir / (f"{pdir.name}.apk" if target.lower() == "android" else f"{pdir.name}.exe")
        bt = "Android" if target.lower() == "android" else "Win64"
        flag = "-buildWindows64Player" if bt == "Win64" else "-buildTarget"
        cmd = [str(editor), "-batchmode", "-quit", "-projectPath", str(pdir), flag, str(out_bin) if bt == "Win64" else "Android"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, creationflags=_NOWIN)
        except subprocess.TimeoutExpired:
            return "Unity build timed out after 5 minutes."
        if proc.returncode != 0:
            return f"Unity build failed ({proc.returncode}): {(proc.stderr or proc.stdout or '')[-300:]}"
        return f"Unity {target} build finished: {out_bin}"
    return f"Unknown Unity action {action}"
