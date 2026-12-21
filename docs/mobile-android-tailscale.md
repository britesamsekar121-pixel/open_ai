# Android + Tailscale Mobile Setup (Bidirectional Control)

This guide connects your **Android phone** and **Windows laptop** so Ultron works in both directions from anywhere:

- **Phone → Laptop:** Open the Ultron PWA (or message your Telegram bot) to chat, send voice commands, open PC apps, read reminders, and run tools.
- **Laptop → Phone:** Ask Ultron on your laptop (or from Telegram) to open phone apps, adjust volume/media, tap/swipe/type, read redacted notifications, inspect the phone screen locally, ring your phone to find it, or prepare calls/SMS (always asks for confirmation first).

---

## 1. Install Tailscale (PC + Android)

1. Install **Tailscale** on your Windows laptop and on your Android phone (Play Store).
2. Sign in with the **same account** on both devices.
3. Note each device's **Tailscale IP** (`100.x.y.z`):
   - Laptop IP: run `tailscale ip -4` on Windows (or check the Tailscale app).
   - Phone IP: shown in the Tailscale Android app.

## 2. Install Android Platform-Tools (`adb`) on Windows

1. Download **Android SDK Platform-Tools** for Windows and extract it (e.g. `C:\platform-tools`).
2. Add that folder to your Windows `PATH`.
3. Verify in PowerShell: `adb version`.

## 3. Enable Wireless Debugging on Android (over Tailscale)

1. On Android: **Settings → About phone** → tap **Build number** 7 times to enable Developer options.
2. **Settings → System → Developer options → Wireless debugging** → turn **On**.
3. Pair once over the same Wi-Fi (Android will remember your PC):
   - Tap **Pair device with pairing code**.
   - On Windows: `adb pair <phone-ip>:<pair-port>` and enter the 6-digit code.
4. Connect over Tailscale (works anywhere once connected; if you want a fixed port `5555`, run `adb tcpip 5555` once while connected over USB or Wi-Fi):
   ```powershell
   adb connect <phone-tailscale-ip>:5555
   adb devices
   ```

## 4. Configure `~/.openjarvis/cloud-keys.env`

Add these lines to `C:\Users\<you>\.openjarvis\cloud-keys.env`:

```ini
# Remote PWA access over Tailscale (localhost stays zero-config)
ULTRON_REMOTE_HOSTS=100.x.y.z,your-pc.tailnet.ts.net
ULTRON_REMOTE_TOKEN=replace-with-a-long-random-secret

# Android ADB target (Tailscale IP:port, or blank for single USB device)
ULTRON_PHONE_ADB=100.a.b.c:5555

# Optional: disable phone control tools anytime
# ULTRON_DISABLE_PHONE_CONTROL=1

# Optional: Telegram bot (text + voice notes anywhere)
# TELEGRAM_BOT_TOKEN=123456:ABC...
```

Generate a strong token in PowerShell:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 5. Run Ultron & Pair Your Phone

1. Start the Ultron API server bound to your Tailscale IP (never `0.0.0.0` on public networks):
   ```powershell
   uv run ultron serve --host 100.x.y.z --port 8000
   ```
   (Build the HUD once first with `cd frontend && npm run build` so FastAPI serves the installable PWA on the same origin.)
2. On your Android phone (with Tailscale ON), open Chrome and visit the one-time pairing URL:
   ```
   http://<laptop-tailscale-ip>:8000/ultron?token=<ULTRON_REMOTE_TOKEN>
   ```
   The HUD automatically saves the token in `localStorage` and removes `?token=...` from the URL bar.
3. In Chrome, tap **⋮ → Add to Home screen / Install app** to install **Ultron** as a full-screen mobile app.

## 6. Example Commands

**From Laptop → Phone:**
- *"Check my phone status / battery."*
- *"Open WhatsApp on my phone."*
- *"Turn phone volume down."* / *"Pause music on my phone."*
- *"Read my phone notifications."* (secrets/OTPs are redacted; treated as untrusted data)
- *"What's on my phone screen?"* (uses local Ollama vision model; screenshot stays on your PC)
- *"Find my phone."* (wakes screen, raises volume, opens Alarms)
- *"Call +1234567890 on my phone."* (asks for your yes before dialing)
- *"Text +1234567890 saying I'll be there in 10 minutes."* (asks for your yes before opening SMS composer)

**From Phone → Laptop (PWA or Telegram):**
- *"Open VS Code on my laptop."*
- *"What's my PC CPU and RAM usage?"*
- *"Set a reminder in 20 minutes to check the oven."*
- Send a **voice note** in Telegram to talk to Ultron hands-free from anywhere.

## Security Notes

- **Localhost is unchanged:** `127.0.0.1` / `localhost` / `[::1]` work with no token.
- **Remote hosts require BOTH:** the exact host in `ULTRON_REMOTE_HOSTS` **and** a matching `Authorization: Bearer <ULTRON_REMOTE_TOKEN>` header (compared with `hmac.compare_digest`).
- **Tailscale-only:** bind to your `100.x.y.z` Tailscale IP so nothing is exposed to public Wi-Fi or the internet.
- **Approval gates:** `phone_call` and `phone_send_sms` never fire automatically — Ultron asks for confirmation first.
- **Privacy:** phone screenshots are analyzed by the local Ollama vision model and never uploaded to cloud LLMs. Notifications are redacted via `ultron_safety.redact()` and tagged as untrusted data.
