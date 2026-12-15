<div align="center">

![ps5-discord-ng — No-PSN Discord voice chat and native Go Live streaming up to 4K60 on PS5](assets/readme-banner.png)

# ps5-discord-ng

**Discord Game Base voice chat and native Go Live streaming (1080p60, 1440p60 & 4K60) for PS5.**

No PSN account, no PC, no capture card, no region checks, and no 13.60 age-assurance gate.
Everything runs in memory from a single ELF payload — a reboot returns your console to stock.

[![PS5](https://img.shields.io/badge/Platform-PlayStation%205-174B91?style=for-the-badge)](#before-installing)
[![Firmware](https://img.shields.io/badge/Firmware-11.00%20%E2%80%93%2013.60-168E78?style=for-the-badge)](#before-installing)
[![DAVE E2EE](https://img.shields.io/badge/Voice%20%26%20Stream-DAVE%20E2EE-5865F2?style=for-the-badge)](#go-live-streaming)
[![MIT License](https://img.shields.io/badge/License-MIT-556477?style=for-the-badge)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20Server-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VEAsPEMkYg)
[![Ko-fi](https://img.shields.io/badge/Support-Ko--fi-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/geodox)

[**Before Installing**](#before-installing) · [**Installation**](#installation) · [**Voice Overlay**](#voice-overlay) · [**Go Live**](#go-live-streaming) · [**FAQ**](#faq)

</div>

---

## Before Installing

> [!IMPORTANT]
> **Offline-activate and fake-sign-in your PS5 user first** (for example with [ps5-account-activator](https://github.com/Epinorr/ps5-account-activator)) if that user has never signed into PSN. Otherwise the PS5 hides the **Game Base** panel completely.

- **Supported firmware:** every PS5 firmware from **11.00** to **13.60**. On any other firmware, `ps5-discord-ng.elf` exits cleanly without changing anything. The Voice Overlay is not available on 11.00, because that firmware doesn't include the system overlay it builds on.
- **Requirements:** A homebrew-enabled PS5 with a payload loader (`elfldr`, autoloader, etc.).
- **Compatibility:** Works alongside [ps5-wh-widgets](https://github.com/geodox/ps5-wh-widgets) in any load order.

---

## Installation

### Payload Manager (recommended)

[PS5 Payload Manager](https://github.com/itsPLK/ps5-payload-manager) installs `ps5-discord-ng` from our catalog and lets you update in one click.

1. Open Payload Manager and go to **Settings** (gear icon) → **Manage Sources**.
2. Select **Add Source**, paste this URL, and press **Add**:

   ```text
   https://raw.githubusercontent.com/geodox/geodox-payloads/main/repo.json
   ```

3. Find **ps5-discord-ng** in the **geodox** source, then install and run it.
4. When a new release is out, install and run it from Payload Manager — it stops the old copy automatically.

### Manual install

Download the latest `ps5-discord-ng.elf` from [GitHub Releases](https://github.com/geodox/ps5-discord-ng/releases) and send or autoload it with your payload loader (`elfldr` on port `9021` recommended). Repeat this to update.

### First-time sign-in

1. On first run, the PS5 shows a notification:

   ```text
   Discord NG: Open http://<ps5-ip>:8099 to sign in
   ```

2. Open that URL on your phone or computer, then scan the **Discord QR code** (or tap **Open in Discord App** on your phone) and confirm login.
3. Your credentials are saved encrypted on the console at `/data/discord-ng/vault.bin`.
4. When launched at the Home screen, `ps5-discord-ng.elf` reloads the PS5 UI automatically so the **Go Live** button appears right away. (If you launched it while a game was running, click **Reload PS5 UI** on `http://<ps5-ip>:8099/` or sign out and back in once.) Then open **Game Base → Discord** and join a voice channel.

> [!WARNING]
> **Use the QR code to sign in.** Pasting a token copied from a browser can get your Discord account disabled for "suspicious activity", because Discord sees the same session active in two places at once. The collapsible **Manual token** option is only a fallback if QR sign-in keeps failing, and asks you to confirm that risk before saving.

**Re-authenticating later:** Create an empty `/data/discord-ng/reauth` file (or delete `/data/discord-ng/vault.bin`) and re-run `ps5-discord-ng.elf`.

---

## Features

### Game Base Discord

Unlocks Sony's native Discord Game Base voice chat without PSN sign-in, region restrictions, or the 13.60 age-assurance gate, with DAVE end-to-end encryption for modern Discord voice servers.

<div align="center">
<img src="assets/discord-gamebase.jpg" alt="PS5 Game Base Discord" width="760">
</div>

### Voice Overlay

Shows your active voice channel on screen over games and the Home screen: who is in the channel, who is speaking, who is muted, a **LIVE** badge while you stream, and popups for new chat messages. Turn it on or off, show or hide yourself, toggle chat popups, and pick a screen corner at `http://<ps5-ip>:8099/`.

<div align="center">
<img src="assets/voice-overlay.jpg" alt="Discord voice overlay on the PS5 Home screen, with a LIVE badge, voice members and a chat popup" width="760">
</div>

### Go Live Streaming

Stream your PS5 gameplay to any Discord voice channel **while staying in Game Base voice chat at the same time**, right from a native **Go Live** button in the PS5 **Discord Voice Chat** panel.

<div align="center">
<table><tr>
<td width="50%"><img src="assets/voice-panel-go-live.png" alt="Discord Voice Chat panel — Go Live button" width="100%"></td>
<td width="50%"><img src="assets/voice-panel-live.png" alt="Discord Voice Chat panel — Live on Discord" width="100%"></td>
</tr><tr>
<td align="center"><sub>Go Live button in the Voice Chat panel</sub></td>
<td align="center"><sub>Active stream with live indicator</sub></td>
</tr></table>
</div>

- **Hardware-encoded video & audio:** Captures H.264 video and 48 kHz stereo Opus audio directly on the PS5. Quality presets: **720p30**, **720p30 (2.5 Mbps)** for weak Wi-Fi, **720p60**, **1080p30**, **1080p60** (up to 10 Mbps), plus experimental **1440p60** (15 Mbps) and **4K60** (20 Mbps).
  > **Warning:** Using **1440p** or **4K** streaming is **very risky** and can result in a **Discord account ban** (especially without Nitro or on anomalous stream parameters). Use at your own risk. 1440p/4K capture also cannot run while Sony Remote Play is connected.
- **DAVE E2EE:** Full end-to-end encryption for voice and Go Live streams.
- **Auto-pause between games:** Pauses the stream when a game closes and resumes automatically when you launch another game.
- **Stream Home Screen (optional):** Enable **Stream Home Screen** from the Voice Chat panel or web UI to show PS5 menus when no game is running, and the Control Center or Home menu when opened over a game. Off by default; there is no audio on Home while no game is running.
- **Auto-reconnect & Rest Mode:** Reconnects automatically (up to 5 attempts) if the connection drops. Rest Mode ends the stream and hides the game from your Discord status until you wake the console.
- **Console & web controls:** Toggle **Go Live / Stop Go Live**, check live status and viewer count, and change **Stream Quality** in the Voice Chat panel or from any browser at `http://<ps5-ip>:8099/`.

---

## FAQ

> [!IMPORTANT]
> Before opening an issue, update to the **latest build** from [GitHub Releases](https://github.com/geodox/ps5-discord-ng/releases) and grab your log file from **`http://<ps5-ip>:8099/api/log`** (or via FTP at `/data/discord-ng/discord-ng.log`). Bug reports without `discord-ng.log` cannot be diagnosed.

<details>
<summary><b>Why is there no "Go Live" button in the Voice Chat panel?</b></summary>

1. **Update to the latest release** from [GitHub Releases](https://github.com/geodox/ps5-discord-ng/releases) — older builds missed consoles with different UI revisions; current releases patch dynamically on-console.
2. Click **Reload PS5 UI** on `http://<ps5-ip>:8099/` (or sign out and back in once on your PS5) while `ps5-discord-ng.elf` is running so the Voice Chat panel reloads. (When launched at Home with no game open, this happens automatically.)
3. **Check `discord-ng.log`** for `[hermes_ui] DYNAMICALLY PATCHED NPXS40036`.
4. **Web fallback:** You can always start or stop Go Live and change stream quality from any phone or PC browser at `http://<ps5-ip>:8099/`.

</details>

<details>
<summary><b>QR sign-in asks for a CAPTCHA. What do I do?</b></summary>

- Discord occasionally asks for a CAPTCHA on QR logins (especially on VPNs, new IPs, or repeated attempts). The setup page shows the CAPTCHA directly: solve it and sign-in continues.
- If the CAPTCHA does not load, make sure the device viewing the setup page can reach `hcaptcha.com`, then click **Refresh QR**.
- Older releases stop with `Error: Discord requested CAPTCHA (HTTP/1.1 400 Bad Request)`. Update, or try the QR code again later off VPN.
- **Warning:** Pasting a manual token can get your Discord account disabled. At least one tester's account was disabled for "suspicious activity" after pasting a browser token. Use it only as a last resort, and at your own risk.
- To use the manual fallback, expand **Or paste token manually** below the QR code on `http://<ps5-ip>:8099/`:
  1. Open [discord.com/app](https://discord.com/app) in a desktop browser and sign in.
  2. Open **DevTools (<kbd>F12</kbd>) → Network**, filter by `api`, and click any request to `discord.com/api/...`.
  3. Copy the **`Authorization`** request header value and paste it into the manual token field on `http://<ps5-ip>:8099/`.
- Treat your token like a password — **never** post it in GitHub issues or public chats.

</details>

<details>
<summary><b>Voice chat is stuck on "Switching...", "Joining voice chat..." or "Starting voice chat...". How do I fix it?</b></summary>

1. **Make sure `ps5-discord-ng.elf` is still running** — it stays resident in the background to apply DAVE E2EE support whenever the voice service starts. If it was killed or stopped, Discord rejects the voice connection.
2. **Update to the latest release** from [GitHub Releases](https://github.com/geodox/ps5-discord-ng/releases) — includes the daemon watcher and recovery fixes.
3. **Check DNS and network blockers** — make sure your DNS, router, or PSN blocker is **not** blocking `discord.com`, `*.discord.gg`, or `*.discord.media`.
4. **Check your PS5 date and time** — a wrong system date or year breaks TLS and voice handshakes.
5. Still stuck? Open a [Bug Report](https://github.com/geodox/ps5-discord-ng/issues/new/choose) and attach `/data/discord-ng/discord-ng.log`.

</details>

<details>
<summary><b>Game Base doesn't appear, or it shows "Sign in" or a network error. What's wrong?</b></summary>

- Your local PS5 user must be **offline-activated and fake-signed-in** first if it has never signed into PSN; otherwise PS5 hides Game Base completely. Use [ps5-account-activator](https://github.com/Epinorr/ps5-account-activator) for both.
- **Already activated and fake-signed-in, but Game Base still shows "Sign in":** your DNS is not blocking the Sony server that verifies the sign-in. This usually means your router or ISP is overriding the DNS set on the PS5. Turn off DNS override or DNS hijacking on your router, or use a DNS server your ISP cannot intercept.

</details>

<details>
<summary><b><code>http://&lt;ps5-ip&gt;:8099</code> doesn't load, or no <code>discord-ng.log</code> is created. What now?</b></summary>

- Confirm you are opening port **`:8099`** (not `:8089`).
- Send `ps5-discord-ng.elf` with **`elfldr` (`:9021`)** and wait ~10 seconds after `kstuff` finishes initializing before sending payloads.
- Confirm your downloaded `ps5-discord-ng.elf` is the full ~6.4 MB binary (not truncated).

</details>

<details>
<summary><b>How do I build it myself?</b></summary>

Requires WSL / Linux with [ps5-payload-sdk](https://github.com/ps5-payload-dev/ps5-payload-sdk) and `clang` / `ld.lld`.

```bash
wsl -e bash src/build_payload.sh
```

The unified payload is written to `out/ps5-discord-ng.elf`. To rebuild the embedded Hermes HBC deltas (requires stock `NPXS40036.hbc` dumps), run:

```bash
HBC_TOOLS_DIR=/path/to/hbc-tools HBC_DUMPS_DIR=/path/to/dumps node native_ui/build_hbc_deltas.js
```

`HBC_TOOLS_DIR` holds `hbc.js`, `hbc_rebuild.js` and `make_delta.js`. `HBC_DUMPS_DIR` has one folder per firmware (e.g. `13.20/rnps/NPXS40036.hbc`).

**Source layout:**

```text
src/            payload entry, process hooks, encrypted vault, QR Remote Auth, Hermes UI installer
caves/          position-independent x86_64 code caves (SceShellUI, ScePartyDaemon, SceDiscordDaemon, libhermes)
stream/         native Go Live engine (Avcap2 H.264/Opus, BoringSSL WS, DAVE E2EE, RTP/RTCP, HTTP API on :8099)
native_ui/      Hermes HBC v89 delta builder for the Voice Chat panel Go Live button
icon-worker/    Cloudflare Worker serving Rich Presence game icons (Discord fetches it; the console never contacts Sony)
scripts/        deployment & status helpers (ctl.py)
assets/         README banner and on-console screenshots
```

</details>

---

## Credits

- **PS5 homebrew community** — [ps5-payload-sdk](https://github.com/ps5-payload-dev/ps5-payload-sdk) and the toolchain this project builds with.
- **Discord** — open-source [libdave](https://github.com/discord/libdave) (DAVE E2EE protocol) and [mlspp](https://github.com/cisco/mlspp).
- **Ko-fi supporters** — thank you for [supporting development](https://ko-fi.com/geodox). You keep this project going.
- **Testers** — everyone who tried beta builds on their own console and sent logs in [issues](https://github.com/geodox/ps5-discord-ng/issues) or on [Discord](https://discord.gg/VEAsPEMkYg). Every fix here started with one of your reports.

This is an independent, unofficial community homebrew project. It is not affiliated with or endorsed by Sony Interactive Entertainment, PlayStation, or Discord.

## License

Released under the MIT license — see [LICENSE](LICENSE).
