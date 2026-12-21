# Ultron

**Personal voice AI assistant by Brite Samsekar.**

Say **"Ultron"**, ask anything, control your Windows laptop and Android phone, inspect your screen privately with local vision, and generate 3D models directly in Blender 5.0.

## Key Capabilities

- **Hands-free voice & floating orb:** offline "Ultron" wake word (`faster-whisper`), neural voice output (`edge-tts` / offline SAPI), and Voice ID owner verification.
- **Holographic HUD:** full-screen web interface with live transcript, activity log, image upload for Blender 3D modeling, and neural WebGL2 core at `/ultron`.
- **Cross-device control (Windows ↔ Android):**
  - Open apps on your laptop, your phone, or **both** at once.
  - Tap buttons/icons by name on your phone (`phone_tap_text`) or laptop (`desktop_click`).
  - Scroll/swipe `up`, `down`, `left`, or `right` on both devices.
  - Read your laptop or phone screen privately with a local Ollama vision model.
  - Remote access over **Tailscale** with Bearer token authentication — see [docs/mobile-android-tailscale.md](docs/mobile-android-tailscale.md).
- **Blender 5.0 3D modeling:** create models from built-in presets (`dragon`, `arc_reactor`, `robot`, `sword`, `spaceship`, `house`, `chair`, `table`, `car`, etc.), run custom `bpy` scripts (with safety scan and confirmation gate), or upload an image in chat to build a full-color UV-textured 3D relief model.
- **Local-first safety:** secrets/OTPs are redacted before leaving the PC, and risky actions (calls, SMS, email sending, custom scripts, destructive clicks) wait for confirmation.

## Run Ultron

Double-click **`Start Ultron.cmd`**, or run:

```powershell
.venv\Scripts\pythonw.exe -m ultron.ultron_desktop --open
```

## Configuration

Keys and remote settings live outside the repo in `~/.openjarvis/cloud-keys.env`:

```ini
NVIDIA_API_KEY=...
OMNIROUTE_LOCAL_FALLBACK=qwen3.5:2b
ULTRON_REMOTE_HOSTS=100.x.y.z
ULTRON_REMOTE_TOKEN=...
ULTRON_PHONE_ADB=100.a.b.c:5555
```

Model configuration lives in `~/.openjarvis/config.toml`.

## License

Apache 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
