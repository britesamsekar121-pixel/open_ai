"""Ultron Blender control: generate, export, render, and open 3D models.

Same interface as pc_control / phone_control:
    TOOLS, NAMES, run(name, args, said) and execute(action, args).

Auto-detects Blender on PATH, ULTRON_BLENDER_PATH, or
C:\\Program Files\\Blender Foundation\\Blender *\\blender.exe.
Models are saved in ~/Documents/UltronBlender (override with ULTRON_BLENDER_DIR).

Disable with ULTRON_DISABLE_BLENDER=1.

Safety model (OWASP LLM06 / code execution):
- Built-in parametric presets (arc_reactor, robot, sword, spaceship, house,
  chair, table, car, primitive shapes) run directly in headless Blender.
- Custom Blender Python scripts (`blender_run_script` or `script` param) are
  scanned for dangerous imports/calls (subprocess, socket, network, os.system,
  etc.) and held for explicit user confirmation ({"confirm": ...}) before
  running.
- Files opened or rendered are restricted to the UltronBlender output folder.
"""

from __future__ import annotations

import ast
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ultron.core.paths import get_config_dir

logger = logging.getLogger(__name__)

_NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ALLOWED_FORMATS = {"blend", "glb", "gltf", "obj", "stl", "fbx"}
_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")

_BLOCKED_IMPORTS = {
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
    "ctypes",
    "winreg",
    "webbrowser",
    "multiprocessing",
}
_BLOCKED_ATTRS = {
    "system",
    "popen",
    "spawn",
    "execv",
    "execl",
    "rmtree",
    "remove",
    "unlink",
    "rmdir",
    "Popen",
}
_BLOCKED_CALLS = {"eval", "exec", "__import__", "compile"}

_COLORS: dict[str, tuple[float, float, float, float]] = {
    "red": (0.85, 0.08, 0.08, 1.0),
    "ultron": (0.9, 0.06, 0.06, 1.0),
    "blue": (0.08, 0.35, 0.9, 1.0),
    "cyan": (0.05, 0.85, 0.95, 1.0),
    "green": (0.1, 0.75, 0.2, 1.0),
    "yellow": (0.95, 0.8, 0.1, 1.0),
    "orange": (0.95, 0.4, 0.05, 1.0),
    "purple": (0.55, 0.15, 0.85, 1.0),
    "white": (0.92, 0.92, 0.95, 1.0),
    "black": (0.05, 0.05, 0.06, 1.0),
    "silver": (0.78, 0.8, 0.84, 1.0),
    "gold": (0.95, 0.72, 0.2, 1.0),
    "gray": (0.45, 0.47, 0.5, 1.0),
    "grey": (0.45, 0.47, 0.5, 1.0),
    "brown": (0.4, 0.22, 0.1, 1.0),
    "wood": (0.45, 0.26, 0.12, 1.0),
    "metal": (0.65, 0.68, 0.72, 1.0),
}

_PRESETS = (
    "dragon",
    "arc_reactor",
    "robot",
    "sword",
    "spaceship",
    "house",
    "chair",
    "table",
    "car",
    "cube",
    "sphere",
    "cylinder",
    "cone",
    "torus",
    "suzanne",
    "monkey",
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


_S = {"type": "string"}
_B = {"type": "boolean"}
_N = {"type": "number"}

TOOLS: list[dict[str, Any]] = [
    _fn(
        "blender_status",
        "Check if Blender is installed, its version, path, and the UltronBlender output folder.",
    ),
    _fn(
        "blender_create_model",
        (
            "Create a 3D model in Blender headless mode, save as .blend, optionally export "
            "(.glb, .obj, .stl, .fbx), and render a preview PNG. Built-in presets: "
            + ", ".join(_PRESETS)
            + ". Can also open the finished model directly in Blender GUI."
        ),
        {
            "preset": {
                "type": "string",
                "description": "Preset name (e.g. arc_reactor, robot, sword, spaceship, house, chair, table, car, cube, sphere, torus, suzanne).",
            },
            "name": {
                "type": "string",
                "description": "Output file base name (without extension).",
            },
            "color": {
                "type": "string",
                "description": "Color or material name (e.g. red, blue, cyan, gold, silver, metal, wood, ultron).",
            },
            "scale": _N,
            "metallic": _N,
            "roughness": _N,
            "export_format": {
                "type": "string",
                "description": "Optional export format: glb, gltf, obj, stl, fbx.",
            },
            "render_preview": _B,
            "open_in_blender": _B,
        },
        ["preset"],
    ),
    _fn(
        "blender_run_script",
        (
            "Create or modify any custom 3D model in Blender by running custom bpy Python code. "
            "Always asks the user to confirm before running. Saves output to UltronBlender folder "
            "as .blend and optionally exports and renders a preview."
        ),
        {
            "script": {
                "type": "string",
                "description": "Blender Python (bpy) code that builds the 3D scene/model. Do not import subprocess/socket/http.",
            },
            "name": {
                "type": "string",
                "description": "Output file base name (without extension).",
            },
            "export_format": _S,
            "render_preview": _B,
            "open_in_blender": _B,
        },
        ["script"],
    ),
    _fn(
        "blender_render_preview",
        "Render a lit PNG preview image of a saved .blend model in the UltronBlender folder.",
        {"file": _S},
        ["file"],
    ),
    _fn(
        "blender_open_model",
        "Open a saved .blend model from the UltronBlender folder in the Blender desktop app.",
        {"file": _S},
        ["file"],
    ),
    _fn(
        "blender_list_models",
        "List 3D models and previews saved in the UltronBlender folder.",
    ),
    _fn(
        "blender_from_image",
        (
            "Create a REAL 360-degree 3D character/object model in Blender from a 2D image the user uploaded "
            "in chat (uses its image_id from the [Attached image: ... | id: ...] tag). "
            "Default mode='ai_3d' uses Tencent Hunyuan3D-2 to generate a true full-volume textured 3D .glb mesh, "
            "imports it into Blender 5.0, centers/scales it, saves .blend, renders a preview PNG, and can open in Blender. "
            "Also supports mode='relief' (local 2.5D bas-relief) and mode='reference' (flat reference plane)."
        ),
        {
            "image_id": {
                "type": "string",
                "description": "Uploaded image filename/id from the [Attached image: ... | id: ...] tag.",
            },
            "name": _S,
            "mode": {
                "type": "string",
                "description": "ai_3d (default true 360-degree textured 3D mesh via Hunyuan3D-2), relief (local 2.5D plaque), or reference (flat plane).",
            },
            "depth": {
                "type": "number",
                "description": "3D extrusion depth for relief mode only (default 0.35).",
            },
            "export_format": _S,
            "render_preview": _B,
            "open_in_blender": _B,
        },
        ["image_id"],
    ),
]

NAMES = {t["function"]["name"] for t in TOOLS}


def _output_dir() -> Path:
    custom = os.environ.get("ULTRON_BLENDER_DIR", "").strip()
    p = Path(custom) if custom else (Path.home() / "Documents" / "UltronBlender")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _find_blender() -> str | None:
    env_path = os.environ.get("ULTRON_BLENDER_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path
    found = shutil.which("blender")
    if found:
        return found
    base = Path(r"C:\Program Files\Blender Foundation")
    if base.is_dir():
        candidates = sorted(
            base.glob("Blender */blender.exe"),
            key=lambda p: p.parent.name,
            reverse=True,
        )
        if candidates:
            return str(candidates[0])
    return None


def _safe_stem(name: str, fallback: str = "ultron_model") -> str:
    cleaned = _SAFE_NAME_RE.sub("_", (name or "").strip()).strip("._-")
    return (cleaned[:60] or fallback)


def _resolve_output_file(filename: str) -> Path | None:
    out = _output_dir().resolve()
    raw = filename.strip()
    if not raw:
        return None
    cand = (out / raw).resolve()
    if not cand.exists() and not raw.lower().endswith(".blend"):
        cand = (out / f"{raw}.blend").resolve()
    if out not in cand.parents or not cand.is_file():
        return None
    return cand


def _color_rgba(color: str) -> tuple[float, float, float, float]:
    c = (color or "").strip().lower()
    if c in _COLORS:
        return _COLORS[c]
    if c.startswith("#") and len(c) in (4, 7):
        h = c[1:]
        if len(h) == 3:
            h = "".join(ch * 2 for ch in h)
        try:
            r = int(h[0:2], 16) / 255.0
            g = int(h[2:4], 16) / 255.0
            b = int(h[4:6], 16) / 255.0
            return (r, g, b, 1.0)
        except ValueError:
            pass
    return _COLORS["silver"]


def _check_script_safety(script: str) -> str | None:
    """Reject clearly dangerous imports/calls before running bpy code."""
    try:
        tree = ast.parse(script)
    except SyntaxError as exc:
        return f"Python syntax error in Blender script: {exc.msg} (line {exc.lineno})."
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in _BLOCKED_IMPORTS:
                    return f"Blocked unsafe import '{alias.name}' in Blender script."
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".", 1)[0]
            if root in _BLOCKED_IMPORTS:
                return f"Blocked unsafe import '{node.module}' in Blender script."
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _BLOCKED_CALLS:
                return f"Blocked unsafe call '{node.func.id}()' in Blender script."
            if isinstance(node.func, ast.Attribute) and node.func.attr in _BLOCKED_ATTRS:
                return f"Blocked unsafe method '.{node.func.attr}()' in Blender script."
    return None


def _export_snippet(export_path: Path | None, fmt: str) -> str:
    if not export_path or not fmt or fmt == "blend":
        return ""
    p = repr(str(export_path))
    if fmt in ("glb", "gltf"):
        ef = "GLB" if fmt == "glb" else "GLTF_SEPARATE"
        return f"\nbpy.ops.export_scene.gltf(filepath={p}, export_format={ef!r})\n"
    if fmt == "obj":
        return (
            f"\ntry:\n"
            f"    bpy.ops.wm.obj_export(filepath={p})\n"
            f"except Exception:\n"
            f"    bpy.ops.export_scene.obj(filepath={p})\n"
        )
    if fmt == "stl":
        return (
            f"\ntry:\n"
            f"    bpy.ops.wm.stl_export(filepath={p})\n"
            f"except Exception:\n"
            f"    bpy.ops.export_mesh.stl(filepath={p})\n"
        )
    if fmt == "fbx":
        return f"\nbpy.ops.export_scene.fbx(filepath={p})\n"
    return ""


def _uploads_dir() -> Path:
    p = get_config_dir() / "uploads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _resolve_upload(image_id: str) -> Path | None:
    root = _uploads_dir().resolve()
    raw = (image_id or "").strip()
    if not raw:
        return None
    # Strip any directory components to prevent path traversal
    cand = (root / Path(raw).name).resolve()
    if root not in cand.parents or not cand.is_file():
        return None
    return cand


def _render_snippet(preview_path: Path | None) -> str:
    if not preview_path:
        return ""
    p = repr(str(preview_path))
    return f"""
def _ultron_setup_render(out_path):
    from mathutils import Vector
    scene = bpy.context.scene
    meshes = [o for o in scene.objects if o.type == 'MESH' and len(o.data.polygons) > 0]
    if meshes:
        pts = [o.matrix_world @ Vector(c) for o in meshes for c in o.bound_box]
        mn = Vector((min(v.x for v in pts), min(v.y for v in pts), min(v.z for v in pts)))
        mx = Vector((max(v.x for v in pts), max(v.y for v in pts), max(v.z for v in pts)))
        center = (mn + mx) * 0.5
        size = max((mx - mn).length, 1.0)
    else:
        center = Vector((0.0, 0.0, 1.0))
        size = 4.0

    dist = size * 1.45
    cam = next((o for o in scene.objects if o.type == 'CAMERA'), None)
    if not cam:
        bpy.ops.object.camera_add(location=(center.x + dist * 0.72, center.y - dist * 0.85, center.z + dist * 0.42))
        cam = bpy.context.active_object
        scene.camera = cam
    direction = center - cam.location
    if direction.length > 0.001:
        cam.rotation_euler = direction.to_track_quat('-Z', 'Y').to_euler()
    cam.data.clip_end = max(100.0, size * 20.0)

    if not any(o.type == 'LIGHT' for o in scene.objects):
        bpy.ops.object.light_add(type='AREA', location=(center.x + dist * 0.8, center.y - dist * 0.7, center.z + dist * 0.9))
        key = bpy.context.active_object
        key.data.energy = max(250.0, size * size * 28.0)
        key.data.size = max(2.0, size * 0.8)
        bpy.ops.object.light_add(type='POINT', location=(center.x - dist * 0.9, center.y + dist * 0.5, center.z + dist * 0.5))
        fill = bpy.context.active_object
        fill.data.energy = max(90.0, size * size * 12.0)
    world = scene.world
    if world and world.use_nodes:
        bg = world.node_tree.nodes.get('Background')
        if bg:
            bg.inputs[0].default_value = (0.04, 0.04, 0.055, 1.0)
            bg.inputs[1].default_value = 0.9
    for engine in ('BLENDER_EEVEE', 'BLENDER_EEVEE_NEXT', 'CYCLES'):
        try:
            scene.render.engine = engine
            break
        except Exception:
            continue
    scene.render.resolution_x = 960
    scene.render.resolution_y = 640
    scene.render.image_settings.file_format = 'PNG'
    scene.render.filepath = out_path
    bpy.ops.render.render(write_still=True)

_ultron_setup_render({p})
"""


_MESH_CHECK_SNIPPET = """
def _ultron_validate_scene():
    meshes = [o for o in bpy.context.scene.objects if o.type == 'MESH']
    verts = sum(len(o.data.vertices) for o in meshes)
    faces = sum(len(o.data.polygons) for o in meshes)
    print(f"ULTRON_MESH_STATS meshes={len(meshes)} verts={verts} faces={faces}")
    if len(meshes) == 0 or faces == 0:
        raise RuntimeError(
            f"ULTRON_EMPTY_GEOMETRY: Created {len(meshes)} mesh(es), {verts} verts, {faces} faces. "
            "Do NOT create bare vertices or empty meshes; build solid 3D geometry using "
            "bpy.ops.mesh.primitive_*, ultron_tube(), bmesh, or valid polygon face indices."
        )

_ultron_validate_scene()
"""


_HELPER_SNIPPET = """
import bpy, math

def ultron_mat(name, color, metallic=0.65, roughness=0.3, emission=None, emit_strength=0.0):
    m = bpy.data.materials.new(name=name)
    m.use_nodes = True
    bsdf = m.node_tree.nodes.get('Principled BSDF')
    if bsdf:
        bsdf.inputs['Base Color'].default_value = color
        if 'Metallic' in bsdf.inputs:
            bsdf.inputs['Metallic'].default_value = metallic
        if 'Roughness' in bsdf.inputs:
            bsdf.inputs['Roughness'].default_value = roughness
        if emission and 'Emission Color' in bsdf.inputs:
            bsdf.inputs['Emission Color'].default_value = emission
            bsdf.inputs['Emission Strength'].default_value = emit_strength
    return m

def ultron_apply(obj, mat):
    if getattr(obj.data, 'materials', None) is not None:
        if obj.data.materials:
            obj.data.materials[0] = mat
        else:
            obj.data.materials.append(mat)

def ultron_tube(name, points, radii, mat=None, bevel_res=6):
    # Create a smooth tapered solid tube along 3D points [(x,y,z), ...]
    curve_data = bpy.data.curves.new(name=name + '_curve', type='CURVE')
    curve_data.dimensions = '3D'
    curve_data.bevel_depth = 1.0
    curve_data.bevel_resolution = bevel_res
    curve_data.use_fill_caps = True
    spline = curve_data.splines.new('NURBS')
    spline.points.add(len(points) - 1)
    for i, (pt, r) in enumerate(zip(points, radii)):
        spline.points[i].co = (pt[0], pt[1], pt[2], 1.0)
        spline.points[i].radius = r
    spline.use_endpoint_u = True
    obj = bpy.data.objects.new(name, curve_data)
    bpy.context.collection.objects.link(obj)
    bpy.ops.object.select_all(action='DESELECT')
    obj.select_set(True)
    bpy.context.view_layer.objects.active = obj
    bpy.ops.object.convert(target='MESH')
    mesh_obj = bpy.context.active_object
    bpy.ops.object.shade_smooth()
    if mat:
        ultron_apply(mesh_obj, mat)
    return mesh_obj
"""


def _preset_body(
    preset: str,
    rgba: tuple[float, float, float, float],
    scale: float,
    metallic: float,
    roughness: float,
) -> str:
    p = preset.strip().lower().replace(" ", "_").replace("-", "_")
    header = f"""
import bpy, math

bpy.ops.wm.read_factory_settings(use_empty=True)

def _mat(name, color, metallic={metallic!r}, roughness={roughness!r}, emission=None, emit_strength=0.0):
    m = bpy.data.materials.new(name=name)
    m.use_nodes = True
    bsdf = m.node_tree.nodes.get('Principled BSDF')
    if bsdf:
        bsdf.inputs['Base Color'].default_value = color
        if 'Metallic' in bsdf.inputs:
            bsdf.inputs['Metallic'].default_value = metallic
        if 'Roughness' in bsdf.inputs:
            bsdf.inputs['Roughness'].default_value = roughness
        if emission and 'Emission Color' in bsdf.inputs:
            bsdf.inputs['Emission Color'].default_value = emission
            bsdf.inputs['Emission Strength'].default_value = emit_strength
    return m

def _apply(obj, mat):
    if obj.data.materials:
        obj.data.materials[0] = mat
    else:
        obj.data.materials.append(mat)

_MAIN = _mat('UltronMain', {rgba!r})
_DARK = _mat('UltronDark', (0.08, 0.08, 0.1, 1.0), metallic=0.8, roughness=0.3)
_GLOW = _mat('UltronGlow', (0.15, 0.85, 1.0, 1.0), metallic=0.0, roughness=0.1, emission=(0.15, 0.85, 1.0, 1.0), emit_strength=8.0)
_RED_GLOW = _mat('UltronRedGlow', (1.0, 0.1, 0.08, 1.0), metallic=0.0, roughness=0.1, emission=(1.0, 0.1, 0.08, 1.0), emit_strength=8.0)
_S = {scale!r}
"""
    bodies = {
        "dragon": """
# Stylized full-body dragon built from solid smooth tapered NURBS tubes, wings, horns, legs & spikes
_SCALES = _mat('DragonScales', _MAIN.node_tree.nodes['Principled BSDF'].inputs['Base Color'].default_value, metallic=0.35, roughness=0.38)
_BELLY = _mat('DragonBelly', (0.72, 0.56, 0.34, 1.0), metallic=0.25, roughness=0.45)
_WING = _mat('DragonWing', (0.38, 0.06, 0.06, 1.0), metallic=0.05, roughness=0.55)
_HORN = _mat('DragonHorn', (0.14, 0.12, 0.10, 1.0), metallic=0.15, roughness=0.35)
_EYE = _mat('DragonEye', (1.0, 0.45, 0.05, 1.0), metallic=0.0, roughness=0.08, emission=(1.0, 0.45, 0.05, 1.0), emit_strength=10.0)

def _tube(name, pts, rads, mat):
    cd = bpy.data.curves.new(name=name + '_c', type='CURVE')
    cd.dimensions = '3D'
    cd.bevel_depth = 1.0
    cd.bevel_resolution = 6
    cd.use_fill_caps = True
    sp = cd.splines.new('NURBS')
    sp.points.add(len(pts) - 1)
    for i, (pt, r) in enumerate(zip(pts, rads)):
        sp.points[i].co = (pt[0]*_S, pt[1]*_S, pt[2]*_S, 1.0)
        sp.points[i].radius = r * _S
    sp.use_endpoint_u = True
    obj = bpy.data.objects.new(name, cd)
    bpy.context.collection.objects.link(obj)
    bpy.ops.object.select_all(action='DESELECT')
    obj.select_set(True)
    bpy.context.view_layer.objects.active = obj
    bpy.ops.object.convert(target='MESH')
    o = bpy.context.active_object
    bpy.ops.object.shade_smooth()
    _apply(o, mat)
    return o

# Spine: tail -> torso -> arched neck -> head
_spine_pts = [
    (0.0,  5.2, 0.45),
    (0.55, 4.1, 0.55),
    (0.15, 2.8, 0.72),
    (0.0,  1.5, 1.15),
    (0.0,  0.2, 1.55),
    (0.0, -1.0, 1.85),
    (0.0, -1.9, 2.45),
    (0.0, -2.2, 3.25),
    (0.0, -2.7, 3.65),
]
_spine_rads = [0.06, 0.14, 0.28, 0.52, 0.72, 0.62, 0.36, 0.28, 0.24]
_tube('DragonBody', _spine_pts, _spine_rads, _SCALES)

# Belly ridge
_belly_pts = [(0.0, 1.6, 0.85), (0.0, 0.2, 1.05), (0.0, -1.0, 1.38), (0.0, -1.75, 2.15)]
_belly_rads = [0.22, 0.40, 0.34, 0.20]
_tube('DragonBelly', _belly_pts, _belly_rads, _BELLY)

# Skull & snout & lower jaw
bpy.ops.mesh.primitive_uv_sphere_add(segments=24, ring_count=16, radius=0.42*_S, location=(0.0, -2.85*_S, 3.68*_S))
_skull = bpy.context.active_object
_skull.scale = (0.85, 1.25, 0.82)
bpy.ops.object.shade_smooth()
_apply(_skull, _SCALES)

_tube('DragonSnout', [(0.0, -2.95, 3.65), (0.0, -3.55, 3.58), (0.0, -3.95, 3.52)], [0.28, 0.20, 0.14], _SCALES)
_tube('DragonJaw', [(0.0, -2.95, 3.38), (0.0, -3.50, 3.25), (0.0, -3.82, 3.22)], [0.18, 0.13, 0.08], _BELLY)

# Glowing eyes
for _s in (-1, 1):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=16, ring_count=12, radius=0.075*_S, location=(_s*0.24*_S, -3.12*_S, 3.80*_S))
    _apply(bpy.context.active_object, _EYE)

# Swept horns
for _s in (-1, 1):
    _tube(f'DragonHorn_{_s}', [(_s*0.18, -2.65, 3.92), (_s*0.42, -2.15, 4.32), (_s*0.58, -1.65, 4.55)], [0.09, 0.055, 0.015], _HORN)

# Dorsal spine spikes
for _i, (_x, _y, _z, _sz) in enumerate([
    (0.0, -2.1, 3.55, 0.26), (0.0, -1.6, 2.75, 0.30), (0.0, -0.9, 2.40, 0.36),
    (0.0,  0.0, 2.25, 0.38), (0.0,  0.9, 1.92, 0.34), (0.0,  1.8, 1.50, 0.28),
    (0.0,  2.8, 1.05, 0.22), (0.0,  3.9, 0.78, 0.18),
]):
    bpy.ops.mesh.primitive_cone_add(vertices=8, radius1=0.08*_S, depth=_sz*_S, location=(_x*_S, _y*_S, (_z + _sz*0.45)*_S))
    _sp = bpy.context.active_object
    _sp.rotation_euler = (0.35, 0, 0)
    _apply(_sp, _HORN)

# Tail blade tip
bpy.ops.mesh.primitive_cone_add(vertices=4, radius1=0.22*_S, depth=0.65*_S, location=(0.0, 5.45*_S, 0.45*_S))
_tb = bpy.context.active_object
_tb.scale = (0.4, 1.0, 1.2)
_tb.rotation_euler = (-math.pi/2, 0, 0)
_apply(_tb, _HORN)

# 4 Legs + claws
for _side in (-1, 1):
    # Front leg
    _tube(f'FrontLeg_{_side}', [(_side*0.48, -0.75, 1.45), (_side*0.82, -0.95, 0.85), (_side*0.78, -1.10, 0.15)], [0.24, 0.17, 0.13], _SCALES)
    # Hind leg
    _tube(f'HindLeg_{_side}', [(_side*0.52, 1.15, 1.18), (_side*0.88, 0.95, 0.72), (_side*0.80, 1.18, 0.15)], [0.28, 0.19, 0.14], _SCALES)
    for _fy in (-1.10, 1.18):
        bpy.ops.mesh.primitive_cube_add(size=1.0, location=(_side*0.78*_S, (_fy - 0.18)*_S, 0.08*_S))
        _ft = bpy.context.active_object
        _ft.scale = (0.20*_S, 0.28*_S, 0.08*_S)
        _apply(_ft, _HORN)

# Large outstretched bat-like wings (bones + solid membrane faces)
for _side in (-1, 1):
    _sh = (_side*0.45, -0.65, 2.05)
    _el = (_side*1.95, -0.15, 3.15)
    _wr = (_side*3.35, -0.75, 3.95)
    _t1 = (_side*4.65, -0.05, 3.45)
    _t2 = (_side*4.15,  1.25, 2.45)
    _t3 = (_side*2.95,  1.75, 1.95)
    _t4 = (_side*1.55,  1.35, 1.55)
    _tube(f'WingArm_{_side}', [_sh, _el, _wr, _t1], [0.14, 0.10, 0.08, 0.025], _SCALES)
    for _fi, _tip in enumerate((_t2, _t3, _t4)):
        _tube(f'WingFinger_{_side}_{_fi}', [_wr, _tip], [0.045, 0.015], _HORN)
    # Solid wing membrane mesh
    _verts = [(p[0]*_S, p[1]*_S, p[2]*_S) for p in (_sh, _el, _wr, _t1, _t2, _t3, _t4)]
    _faces = [(2, 3, 4), (2, 4, 5), (2, 5, 6), (1, 2, 6), (0, 1, 6)]
    _wm = bpy.data.meshes.new(f'WingMembrane_{_side}_mesh')
    _wm.from_pydata(_verts, [], _faces)
    _wm.update()
    _wo = bpy.data.objects.new(f'WingMembrane_{_side}', _wm)
    bpy.context.collection.objects.link(_wo)
    _sol = _wo.modifiers.new('Solidify', 'SOLIDIFY')
    _sol.thickness = 0.04 * _S
    _apply(_wo, _WING)
""",
        "cube": """
bpy.ops.mesh.primitive_cube_add(size=2.0*_S, location=(0, 0, _S))
_apply(bpy.context.active_object, _MAIN)
""",
        "sphere": """
bpy.ops.mesh.primitive_uv_sphere_add(segments=48, ring_count=24, radius=_S, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "cylinder": """
bpy.ops.mesh.primitive_cylinder_add(vertices=48, radius=0.8*_S, depth=2.0*_S, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "cone": """
bpy.ops.mesh.primitive_cone_add(vertices=48, radius1=_S, depth=2.0*_S, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "torus": """
bpy.ops.mesh.primitive_torus_add(major_radius=_S, minor_radius=0.32*_S, major_segments=64, minor_segments=24, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "suzanne": """
bpy.ops.mesh.primitive_monkey_add(size=2.0*_S, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "monkey": """
bpy.ops.mesh.primitive_monkey_add(size=2.0*_S, location=(0, 0, _S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _MAIN)
""",
        "arc_reactor": """
bpy.ops.mesh.primitive_cylinder_add(vertices=64, radius=1.3*_S, depth=0.35*_S, location=(0, 0, 0.2*_S))
_apply(bpy.context.active_object, _DARK)
bpy.ops.mesh.primitive_torus_add(major_radius=1.0*_S, minor_radius=0.14*_S, major_segments=64, minor_segments=24, location=(0, 0, 0.4*_S))
bpy.ops.object.shade_smooth()
_apply(bpy.context.active_object, _GLOW)
bpy.ops.mesh.primitive_cylinder_add(vertices=48, radius=0.45*_S, depth=0.18*_S, location=(0, 0, 0.42*_S))
_apply(bpy.context.active_object, _GLOW)
for i in range(10):
    a = i * (2 * math.pi / 10)
    bpy.ops.mesh.primitive_cube_add(size=0.18*_S, location=(math.cos(a)*1.0*_S, math.sin(a)*1.0*_S, 0.42*_S))
    coil = bpy.context.active_object
    coil.scale = (1.6, 0.85, 0.9)
    coil.rotation_euler = (0, 0, a)
    _apply(coil, _MAIN)
""",
        "sword": """
# Blade
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 2.2*_S))
blade = bpy.context.active_object
blade.scale = (0.16*_S, 0.04*_S, 1.55*_S)
_apply(blade, _MAIN)
# Tip
bpy.ops.mesh.primitive_cone_add(vertices=4, radius1=0.22*_S, depth=0.55*_S, location=(0, 0, 4.02*_S))
tip = bpy.context.active_object
tip.scale = (1.0, 0.25, 1.0)
tip.rotation_euler = (0, 0, math.pi/4)
_apply(tip, _MAIN)
# Crossguard
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 0.65*_S))
guard = bpy.context.active_object
guard.scale = (0.65*_S, 0.1*_S, 0.08*_S)
_apply(guard, _DARK)
# Grip
bpy.ops.mesh.primitive_cylinder_add(vertices=24, radius=0.07*_S, depth=0.75*_S, location=(0, 0, 0.25*_S))
_apply(bpy.context.active_object, _DARK)
# Pommel
bpy.ops.mesh.primitive_uv_sphere_add(radius=0.12*_S, location=(0, 0, -0.15*_S))
_apply(bpy.context.active_object, _RED_GLOW)
""",
        "robot": """
# Torso
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 1.8*_S))
torso = bpy.context.active_object
torso.scale = (0.65*_S, 0.4*_S, 0.8*_S)
_apply(torso, _MAIN)
# Core
bpy.ops.mesh.primitive_uv_sphere_add(radius=0.16*_S, location=(0, -0.38*_S, 2.0*_S))
_apply(bpy.context.active_object, _RED_GLOW)
# Head
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 2.95*_S))
head = bpy.context.active_object
head.scale = (0.36*_S, 0.34*_S, 0.32*_S)
_apply(head, _MAIN)
# Eyes
for ex in (-0.14*_S, 0.14*_S):
    bpy.ops.mesh.primitive_uv_sphere_add(radius=0.06*_S, location=(ex, -0.34*_S, 2.98*_S))
    _apply(bpy.context.active_object, _RED_GLOW)
# Arms
for ax in (-0.88*_S, 0.88*_S):
    bpy.ops.mesh.primitive_cylinder_add(vertices=20, radius=0.14*_S, depth=1.15*_S, location=(ax, 0, 1.85*_S))
    _apply(bpy.context.active_object, _DARK)
# Legs
for lx in (-0.32*_S, 0.32*_S):
    bpy.ops.mesh.primitive_cylinder_add(vertices=20, radius=0.17*_S, depth=1.1*_S, location=(lx, 0, 0.55*_S))
    _apply(bpy.context.active_object, _DARK)
""",
        "spaceship": """
bpy.ops.mesh.primitive_cone_add(vertices=12, radius1=0.7*_S, depth=3.2*_S, location=(0, 0, 0.8*_S))
hull = bpy.context.active_object
hull.rotation_euler = (math.pi/2, 0, 0)
hull.scale = (1.1, 0.55, 1.0)
_apply(hull, _MAIN)
# Wings
for side in (-1, 1):
    bpy.ops.mesh.primitive_cube_add(size=1.0, location=(side*1.25*_S, 0.5*_S, 0.72*_S))
    w = bpy.context.active_object
    w.scale = (0.95*_S, 0.55*_S, 0.06*_S)
    w.rotation_euler = (0, 0, side*0.25)
    _apply(w, _DARK)
# Thrusters
for ex in (-0.38*_S, 0.38*_S):
    bpy.ops.mesh.primitive_cylinder_add(vertices=24, radius=0.18*_S, depth=0.35*_S, location=(ex, 1.6*_S, 0.8*_S))
    t = bpy.context.active_object
    t.rotation_euler = (math.pi/2, 0, 0)
    _apply(t, _GLOW)
""",
        "house": """
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 1.0*_S))
base = bpy.context.active_object
base.scale = (1.5*_S, 1.2*_S, 1.0*_S)
_apply(base, _MAIN)
bpy.ops.mesh.primitive_cone_add(vertices=4, radius1=2.1*_S, depth=1.25*_S, location=(0, 0, 2.6*_S))
roof = bpy.context.active_object
roof.rotation_euler = (0, 0, math.pi/4)
roof.scale = (1.1, 0.9, 1.0)
_apply(roof, _DARK)
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, -1.21*_S, 0.55*_S))
door = bpy.context.active_object
door.scale = (0.3*_S, 0.05*_S, 0.55*_S)
_apply(door, _DARK)
""",
        "chair": """
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 0.95*_S))
seat = bpy.context.active_object
seat.scale = (0.65*_S, 0.65*_S, 0.08*_S)
_apply(seat, _MAIN)
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0.6*_S, 1.65*_S))
back = bpy.context.active_object
back.scale = (0.65*_S, 0.08*_S, 0.65*_S)
_apply(back, _MAIN)
for lx in (-0.55*_S, 0.55*_S):
    for ly in (-0.55*_S, 0.55*_S):
        bpy.ops.mesh.primitive_cylinder_add(vertices=16, radius=0.06*_S, depth=0.95*_S, location=(lx, ly, 0.47*_S))
        _apply(bpy.context.active_object, _DARK)
""",
        "table": """
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 1.1*_S))
top = bpy.context.active_object
top.scale = (1.6*_S, 0.95*_S, 0.09*_S)
_apply(top, _MAIN)
for lx in (-1.35*_S, 1.35*_S):
    for ly in (-0.75*_S, 0.75*_S):
        bpy.ops.mesh.primitive_cylinder_add(vertices=16, radius=0.07*_S, depth=1.1*_S, location=(lx, ly, 0.55*_S))
        _apply(bpy.context.active_object, _DARK)
""",
        "car": """
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0, 0.65*_S))
body = bpy.context.active_object
body.scale = (1.0*_S, 2.0*_S, 0.35*_S)
_apply(body, _MAIN)
bpy.ops.mesh.primitive_cube_add(size=1.0, location=(0, 0.15*_S, 1.2*_S))
cab = bpy.context.active_object
cab.scale = (0.85*_S, 1.05*_S, 0.32*_S)
_apply(cab, _DARK)
for wx in (-1.05*_S, 1.05*_S):
    for wy in (-1.2*_S, 1.2*_S):
        bpy.ops.mesh.primitive_cylinder_add(vertices=28, radius=0.38*_S, depth=0.22*_S, location=(wx, wy, 0.38*_S))
        w = bpy.context.active_object
        w.rotation_euler = (0, math.pi/2, 0)
        _apply(w, _DARK)
""",
    }
    return header + bodies.get(p, bodies["cube"])


def _run_blender_script(
    script_code: str,
    *,
    blend_path: Path | None = None,
    export_path: Path | None = None,
    export_format: str = "",
    preview_path: Path | None = None,
    open_in_gui: bool = False,
    inject_helpers: bool = False,
    validate_mesh: bool = True,
    timeout: float = 120.0,
) -> str:
    blender = _find_blender()
    if not blender:
        return "Blender is not installed on this PC. Install Blender or set ULTRON_BLENDER_PATH."

    full = (_HELPER_SNIPPET + "\n" + script_code) if inject_helpers else script_code
    if validate_mesh:
        full += "\n" + _MESH_CHECK_SNIPPET + "\n"
    if blend_path:
        full += f"\nbpy.ops.wm.save_as_mainfile(filepath={repr(str(blend_path))})\n"
    full += _export_snippet(export_path, export_format)
    full += _render_snippet(preview_path)

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix="ultron_blender_", delete=False, encoding="utf-8"
    ) as tf:
        tf.write(full)
        script_file = Path(tf.name)

    try:
        proc = subprocess.run(
            [blender, "--background", "--python-exit-code", "1", "--python", str(script_file)],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_NOWIN,
        )
    except subprocess.TimeoutExpired:
        return "Blender timed out while building/rendering the model."
    finally:
        try:
            script_file.unlink(missing_ok=True)
        except OSError:
            pass

    if proc.returncode != 0:
        combined = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        for line in combined.splitlines():
            if "ULTRON_EMPTY_GEOMETRY" in line:
                return line.strip()
        tail = "\n".join(combined.splitlines()[-10:])
        return f"Blender exited with error ({proc.returncode}): {tail}"

    saved: list[str] = []
    if blend_path and blend_path.exists():
        saved.append(str(blend_path))
    if export_path and export_path.exists():
        saved.append(str(export_path))
    if preview_path and preview_path.exists():
        saved.append(str(preview_path))

    if open_in_gui and blend_path and blend_path.exists():
        subprocess.Popen([blender, str(blend_path)], creationflags=_NOWIN)

    if not saved:
        return "Blender ran successfully, but no output files were produced."
    msg = "Blender finished successfully. Saved: " + ", ".join(saved)
    if open_in_gui and blend_path and blend_path.exists():
        msg += ". Opened in Blender."
    return msg


def _status() -> str:
    blender = _find_blender()
    out = _output_dir()
    if not blender:
        return f"Blender not found. Output folder is {out}. Set ULTRON_BLENDER_PATH if installed elsewhere."
    version = "unknown"
    try:
        proc = subprocess.run(
            [blender, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=_NOWIN,
        )
        if proc.returncode == 0 and proc.stdout:
            version = proc.stdout.splitlines()[0].strip()
    except Exception:
        pass
    return f"{version} found at {blender}. Models save to {out}."


def _create_model(args: dict[str, Any]) -> str:
    preset = str(args.get("preset", "")).strip().lower().replace(" ", "_")
    if preset not in _PRESETS:
        return (
            f"Unknown preset '{preset}'. Available presets: {', '.join(_PRESETS)}. "
            "For custom shapes, use blender_run_script."
        )
    stem = _safe_stem(str(args.get("name", "") or f"{preset}_model"))
    rgba = _color_rgba(str(args.get("color", "silver")))
    scale = max(0.1, min(float(args.get("scale", 1.0) or 1.0), 20.0))
    metallic = max(0.0, min(float(args.get("metallic", 0.65) if args.get("metallic") is not None else 0.65), 1.0))
    roughness = max(0.0, min(float(args.get("roughness", 0.3) if args.get("roughness") is not None else 0.3), 1.0))
    fmt = str(args.get("export_format", "") or "").strip().lower().lstrip(".")
    if fmt and fmt not in _ALLOWED_FORMATS:
        return f"Unsupported export format '{fmt}'. Use one of: {', '.join(sorted(_ALLOWED_FORMATS))}."

    out = _output_dir()
    blend_path = out / f"{stem}.blend"
    export_path = (out / f"{stem}.{fmt}") if (fmt and fmt != "blend") else None
    render_preview = bool(args.get("render_preview", True))
    preview_path = (out / f"{stem}_preview.png") if render_preview else None
    open_gui = bool(args.get("open_in_blender", False))

    script = _preset_body(preset, rgba, scale, metallic, roughness)
    return _run_blender_script(
        script,
        blend_path=blend_path,
        export_path=export_path,
        export_format=fmt,
        preview_path=preview_path,
        open_in_gui=open_gui,
    )


def _render_existing(file_arg: str) -> str:
    blend_path = _resolve_output_file(file_arg)
    if not blend_path or blend_path.suffix.lower() != ".blend":
        return f"Model '{file_arg}' not found in {_output_dir()}."
    preview_path = blend_path.with_name(f"{blend_path.stem}_preview.png")
    script = f"import bpy\nbpy.ops.wm.open_mainfile(filepath={repr(str(blend_path))})\n"
    return _run_blender_script(script, preview_path=preview_path)


def _open_existing(file_arg: str) -> str:
    blender = _find_blender()
    if not blender:
        return "Blender is not installed on this PC."
    blend_path = _resolve_output_file(file_arg)
    if not blend_path:
        return f"Model '{file_arg}' not found in {_output_dir()}."
    subprocess.Popen([blender, str(blend_path)], creationflags=_NOWIN)
    return f"Opened {blend_path.name} in Blender."


def _extract_gradio_path(item: Any) -> str | None:
    if isinstance(item, str) and Path(item).is_file():
        return item
    if isinstance(item, dict):
        p = item.get("value") or item.get("path")
        if isinstance(p, str) and Path(p).is_file():
            return p
    return None


def _generate_3d_ai(img_path: Path, dest_glb: Path) -> tuple[bool, str]:
    """Generate a real 360-degree 3D .glb mesh via Hugging Face Hunyuan3D-2."""
    try:
        from gradio_client import Client, handle_file
    except ImportError:
        return False, "gradio_client is not installed. Run: uv pip install gradio_client"

    last_err = ""
    try:
        client = Client("tencent/Hunyuan3D-2", verbose=False)
    except Exception as exc:
        return False, f"Couldn't reach Hunyuan3D-2 service: {exc}"

    # 1. Try full textured 360° mesh (/generation_all)
    try:
        res = client.predict(
            caption=None,
            image=handle_file(str(img_path)),
            mv_image_front=None,
            mv_image_back=None,
            mv_image_left=None,
            mv_image_right=None,
            steps=25,
            guidance_scale=5.0,
            seed=1234,
            octree_resolution=256,
            check_box_rembg=True,
            num_chunks=8000,
            randomize_seed=True,
            api_name="/generation_all",
        )
        # Returns (white_mesh_file, textured_mesh_file, html, stats, seed)
        if isinstance(res, (list, tuple)):
            picked = _extract_gradio_path(res[1]) or _extract_gradio_path(res[0])
            if picked:
                shutil.copy2(picked, dest_glb)
                return True, f"Generated full 360° textured 3D mesh via Hunyuan3D-2 ({dest_glb.name})."
    except Exception as exc:
        last_err = str(exc)
        logger.warning("Hunyuan3D-2 /generation_all failed, trying /shape_generation: %s", last_err)

    # 2. Fallback: clean 360° sculpted geometry (/shape_generation)
    try:
        res = client.predict(
            caption=None,
            image=handle_file(str(img_path)),
            mv_image_front=None,
            mv_image_back=None,
            mv_image_left=None,
            mv_image_right=None,
            steps=35,
            guidance_scale=5.5,
            seed=1234,
            octree_resolution=384,
            check_box_rembg=True,
            num_chunks=8000,
            randomize_seed=True,
            api_name="/shape_generation",
        )
        if isinstance(res, (list, tuple)):
            picked = _extract_gradio_path(res[0])
            if picked:
                shutil.copy2(picked, dest_glb)
                return True, f"Generated 360° 3D shape mesh via Hunyuan3D-2 ({dest_glb.name})."
    except Exception as exc:
        last_err = str(exc)

    return False, (
        f"AI 3D generation (Hunyuan3D-2) failed or is currently busy: {last_err[:220]}. "
        "Please retry in a moment, or ask for mode='relief' for a local 2.5D version."
    )


def _create_from_image(args: dict[str, Any]) -> str:
    img_path = _resolve_upload(str(args.get("image_id", "")))
    if not img_path:
        return "Uploaded image not found. Please attach an image in the chat first."
    mode = str(args.get("mode", "ai_3d") or "ai_3d").strip().lower()
    depth = max(0.05, min(float(args.get("depth", 0.35) or 0.35), 2.0))
    stem = _safe_stem(str(args.get("name", "") or f"model_{img_path.stem}"))
    fmt = str(args.get("export_format", "") or "").strip().lower().lstrip(".")
    if fmt and fmt not in _ALLOWED_FORMATS:
        return f"Unsupported export format '{fmt}'."

    out = _output_dir()
    blend_path = out / f"{stem}.blend"
    export_path = (out / f"{stem}.{fmt}") if (fmt and fmt != "blend") else None
    render_preview = bool(args.get("render_preview", True))
    preview_path = (out / f"{stem}_preview.png") if render_preview else None
    open_gui = bool(args.get("open_in_blender", False))

    if mode in ("ai_3d", "ai", "3d", "character", "mesh"):
        ai_glb = out / f"{stem}.glb"
        ok, info = _generate_3d_ai(img_path, ai_glb)
        if not ok:
            return info
        # Import the generated 360° .glb into Blender 5.0, center on floor, scale cleanly,
        # project original image colors onto UVs when untextured, and set Material Preview shading.
        script = f"""
import bpy
from mathutils import Vector

bpy.ops.wm.read_factory_settings(use_empty=True)
bpy.ops.import_scene.gltf(filepath={repr(str(ai_glb))})

meshes = [o for o in bpy.context.scene.objects if o.type == 'MESH' and len(o.data.polygons) > 0]
if meshes:
    pts = [o.matrix_world @ Vector(c) for o in meshes for c in o.bound_box]
    mn = Vector((min(v.x for v in pts), min(v.y for v in pts), min(v.z for v in pts)))
    mx = Vector((max(v.x for v in pts), max(v.y for v in pts), max(v.z for v in pts)))
    size = max(mx.x - mn.x, mx.y - mn.y, mx.z - mn.z, 0.001)
    scale = 2.5 / size
    center_xy = Vector(((mn.x + mx.x) * 0.5, (mn.y + mx.y) * 0.5, mn.z))

    # Load original image as fallback projection texture if Hunyuan returned shape-only mesh.
    img = bpy.data.images.load({repr(str(img_path))})
    img.pack()
    proj_mat = bpy.data.materials.new('UltronAI3DMat')
    proj_mat.use_nodes = True
    bsdf = proj_mat.node_tree.nodes.get('Principled BSDF')
    tex = proj_mat.node_tree.nodes.new('ShaderNodeTexImage')
    tex.image = img
    proj_mat.node_tree.links.new(tex.outputs['Color'], bsdf.inputs['Base Color'])
    if 'Roughness' in bsdf.inputs:
        bsdf.inputs['Roughness'].default_value = 0.45

    span_x = max(mx.x - mn.x, 0.001)
    span_z = max(mx.z - mn.z, 0.001)
    for o in meshes:
        has_tex = any(
            m and m.use_nodes and any(n.type == 'TEX_IMAGE' for n in m.node_tree.nodes)
            for m in o.data.materials
        )
        if not has_tex:
            mesh = o.data
            if not mesh.uv_layers:
                mesh.uv_layers.new(name='UVMap')
            uv_layer = mesh.uv_layers.active.data
            mw = o.matrix_world
            for poly in mesh.polygons:
                for li in poly.loop_indices:
                    vi = mesh.loops[li].vertex_index
                    wco = mw @ mesh.vertices[vi].co
                    u = max(0.0, min(1.0, (wco.x - mn.x) / span_x))
                    v = max(0.0, min(1.0, (wco.z - mn.z) / span_z))
                    uv_layer[li].uv = (u, v)
            if o.data.materials:
                o.data.materials[0] = proj_mat
            else:
                o.data.materials.append(proj_mat)

        o.scale = (o.scale.x * scale, o.scale.y * scale, o.scale.z * scale)
        o.location = (o.location - center_xy) * scale
        bpy.ops.object.select_all(action='DESELECT')
        o.select_set(True)
        bpy.context.view_layer.objects.active = o
        bpy.ops.object.shade_smooth()

# Default 3D viewport to Material Preview so colors/textures show immediately on open.
for screen in bpy.data.screens:
    for area in screen.areas:
        if area.type == 'VIEW_3D':
            for space in area.spaces:
                if space.type == 'VIEW_3D':
                    space.shading.type = 'MATERIAL'
"""
        # Avoid re-exporting .glb over the source file we just imported
        efmt = "" if fmt == "glb" else fmt
        epath = None if fmt == "glb" else export_path
        result = _run_blender_script(
            script,
            blend_path=blend_path,
            export_path=epath,
            export_format=efmt,
            preview_path=preview_path,
            open_in_gui=open_gui,
            validate_mesh=True,
        )
        return f"{info} {result}"

    if mode == "reference":
        script = f"""
import bpy
bpy.ops.wm.read_factory_settings(use_empty=True)
img = bpy.data.images.load({repr(str(img_path))})
img.pack()
w, h = img.size[0] or 1, img.size[1] or 1
aspect = w / h
bpy.ops.mesh.primitive_plane_add(size=2.0, location=(0, 0, 1.0))
pl = bpy.context.active_object
pl.name = 'ReferenceModel'
pl.scale = (aspect, 1.0, 1.0)
pl.rotation_euler = (1.5708, 0, 0)
m = bpy.data.materials.new('RefMat')
m.use_nodes = True
nodes = m.node_tree.nodes
links = m.node_tree.links
bsdf = nodes.get('Principled BSDF')
tex = nodes.new('ShaderNodeTexImage')
tex.image = img
links.new(tex.outputs['Color'], bsdf.inputs['Base Color'])
pl.data.materials.append(m)
"""
    else:
        # Solid full-color UV-textured 3D relief mesh driven by image luminance
        try:
            from PIL import Image
        except ImportError:
            return "Pillow is required for 3D relief generation from images."
        with Image.open(img_path) as im:
            im = im.convert("RGB")
            w, h = im.size
            max_res = 72
            if w >= h:
                gw = max_res
                gh = max(16, int(round(max_res * h / max(w, 1))))
            else:
                gh = max_res
                gw = max(16, int(round(max_res * w / max(h, 1))))
            small = im.resize((gw, gh)).convert("L")
            heights = [px / 255.0 for px in small.getdata()]
            aspect = w / max(h, 1)

        script = f"""
import bpy
bpy.ops.wm.read_factory_settings(use_empty=True)
gw, gh = {gw}, {gh}
aspect = {aspect!r}
depth = {depth!r}
heights = {heights!r}

half_w = 1.5 * aspect
half_h = 1.5
verts = []
uvs = []
for y in range(gh):
    v = 1.0 - (y / (gh - 1))
    py = -half_h + v * 2.0 * half_h
    for x in range(gw):
        u = x / (gw - 1)
        px = -half_w + u * 2.0 * half_w
        pz = heights[y * gw + x] * depth
        verts.append((px, py, pz))
        uvs.append((u, v))

faces = []
for y in range(gh - 1):
    for x in range(gw - 1):
        a = y * gw + x
        b = a + 1
        c = a + gw + 1
        d = a + gw
        faces.append((a, b, c, d))

mesh = bpy.data.meshes.new('ImageReliefMesh')
mesh.from_pydata(verts, [], faces)
mesh.update()
uv_layer = mesh.uv_layers.new(name='UVMap')
for poly in mesh.polygons:
    for li in poly.loop_indices:
        vi = mesh.loops[li].vertex_index
        uv_layer.data[li].uv = uvs[vi]

obj = bpy.data.objects.new('ImageReliefModel', mesh)
bpy.context.collection.objects.link(obj)
bpy.ops.object.select_all(action='DESELECT')
obj.select_set(True)
bpy.context.view_layer.objects.active = obj
bpy.ops.object.shade_smooth()
sol = obj.modifiers.new('Solidify', 'SOLIDIFY')
sol.thickness = 0.08
sol.offset = -1.0
bpy.ops.object.modifier_apply(modifier='Solidify')

# Stand upright so it faces the camera nicely
obj.rotation_euler = (1.5708, 0, 0)
obj.location = (0, 0, half_h)

# Map the original image as full-color Principled BSDF texture
img = bpy.data.images.load({repr(str(img_path))})
img.pack()
mat = bpy.data.materials.new('ImageReliefMat')
mat.use_nodes = True
nodes = mat.node_tree.nodes
links = mat.node_tree.links
bsdf = nodes.get('Principled BSDF')
tex = nodes.new('ShaderNodeTexImage')
tex.image = img
links.new(tex.outputs['Color'], bsdf.inputs['Base Color'])
if 'Roughness' in bsdf.inputs:
    bsdf.inputs['Roughness'].default_value = 0.42
obj.data.materials.append(mat)
"""
    return _run_blender_script(
        script,
        blend_path=blend_path,
        export_path=export_path,
        export_format=fmt,
        preview_path=preview_path,
        open_in_gui=open_gui,
        validate_mesh=True,
    )


def _list_models() -> str:
    out = _output_dir()
    files = sorted(
        (p for p in out.iterdir() if p.is_file() and p.suffix.lower() in {".blend", ".glb", ".gltf", ".obj", ".stl", ".fbx", ".png"}),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not files:
        return f"No models in {out} yet."
    return f"Models in {out}: " + ", ".join(p.name for p in files[:25])


def run(name: str, args: dict[str, Any], said: str = "") -> Any:
    if name == "blender_status":
        return _status()
    if name == "blender_create_model":
        return _create_model(args)
    if name == "blender_run_script":
        script = str(args.get("script", "")).strip()
        if not script:
            return "Blender script is empty."
        problem = _check_script_safety(script)
        if problem:
            return problem
        stem = _safe_stem(str(args.get("name", "") or "custom_model"))
        fmt = str(args.get("export_format", "") or "").strip().lower().lstrip(".")
        if fmt and fmt not in _ALLOWED_FORMATS:
            return f"Unsupported export format '{fmt}'."
        return {
            "confirm": f"Run custom Blender Python script to build '{stem}.blend'"
            + (f" (and export .{fmt})" if fmt and fmt != "blend" else "")
            + "?",
            "action": "run_script",
            "args": {
                "script": script,
                "name": stem,
                "export_format": fmt,
                "render_preview": bool(args.get("render_preview", True)),
                "open_in_blender": bool(args.get("open_in_blender", False)),
            },
        }
    if name == "blender_render_preview":
        return _render_existing(str(args.get("file", "")))
    if name == "blender_open_model":
        return _open_existing(str(args.get("file", "")))
    if name == "blender_list_models":
        return _list_models()
    if name == "blender_from_image":
        return _create_from_image(args)
    return f"Unknown Blender tool {name}"


def execute(action: str, args: dict[str, Any]) -> str:
    """Run an approval-gated custom Blender Python script after user said yes."""
    if action == "run_script":
        script = str(args.get("script", "")).strip()
        problem = _check_script_safety(script)
        if problem:
            return problem
        stem = _safe_stem(str(args.get("name", "") or "custom_model"))
        fmt = str(args.get("export_format", "") or "").strip().lower().lstrip(".")
        out = _output_dir()
        blend_path = out / f"{stem}.blend"
        export_path = (out / f"{stem}.{fmt}") if (fmt and fmt != "blend") else None
        preview_path = (out / f"{stem}_preview.png") if args.get("render_preview", True) else None
        open_gui = bool(args.get("open_in_blender", False))
        return _run_blender_script(
            script,
            blend_path=blend_path,
            export_path=export_path,
            export_format=fmt,
            preview_path=preview_path,
            open_in_gui=open_gui,
            inject_helpers=True,
            validate_mesh=True,
        )
    return f"Unknown Blender action {action}"
