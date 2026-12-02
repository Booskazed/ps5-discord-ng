<div align="center">

![ps5-discord-ng — No-PSN Discord voice chat & native 1080p60 Go Live on PS5](assets/readme-banner.png)

# ps5-discord-ng

### Discord on PS5, unchained.

**One ELF. No PSN. Full Game Base voice + native 1080p60 Go Live.**

Standalone PS5 payload that enables native Discord Game Base UI, two-way DAVE E2EE voice chat, and hardware-accelerated 1080p60 Go Live streaming **without PSN**, **without country restrictions**, and **without 13.60 age-assurance gating**.

[![PS5](https://img.shields.io/badge/Platform-PlayStation%205-174B91?style=for-the-badge)](#user-flow-no-pc--no-devtools)
[![Firmware](https://img.shields.io/badge/Firmware-13.20%20%7C%2013.60-168E78?style=for-the-badge)](#user-flow-no-pc--no-devtools)
[![DAVE E2EE](https://img.shields.io/badge/Voice%20%26%20Stream-DAVE%20E2EE-5865F2?style=for-the-badge)](#native-go-live-streaming)

</div>

---

![PS5 Game Base Discord](assets/discord-gamebase.jpg)

## User Flow (No PC / No DevTools)
1. Send or autoload `out/ps5-discord-ng.elf` on your PS5.
2. On first run (no saved credentials), the PS5 shows a notification:
   `Discord NG: Open http://<ps5-ip>:8099 to sign in`
3. Open that URL on your phone or browser:
   - Scan the **Discord QR code** (rendered locally as SVG on the PS5) or tap **Open in Discord App** on your phone and confirm login — powered by Discord Remote Auth v2 (`wss://remote-auth-gateway.discord.gg/?v=2`) with RSA-2048 OAEP-SHA256 running directly on the PS5 via `libSceLibreSsl3.sprx`.
   - Or use the collapsible **Manual token** fallback.
4. Your token is encrypted at rest in `/data/discord_ng/vault.bin` (`0600`) using **AES-256-GCM** with a console-bound key derived from the PS5's `OpenPsId` + random salt, and the setup HTTP server shuts down immediately.
5. `ps5-discord-ng.elf` hooks `SceShellUI` (`Sce.Vsh.DiscordAccessor.dll.sprx` + chainable Hermes Control Center UI) and `ScePartyDaemon` (`NPXS40109`), then stays resident watching `SceDiscordDaemon` to patch `libdiscord.sprx + 0xd6997` (`max_dave_protocol_version = 1`) and attach the simultaneous-voice Go Live bridge whenever a voice call starts.

To re-authenticate later, create an empty `/data/discord_ng/reauth` file (or delete `/data/discord_ng/vault.bin`) and re-run `ps5-discord-ng.elf`.

## Native Go Live Streaming
- **Hardware-encoded H.264** (`libSceAvcap2` + `ResourceArbitrator`, up to **1080p @ 60 fps**) + **48 kHz stereo Opus** game audio (`share` ring) + full **DAVE E2EE** (`libdave` + `mlspp` + BoringSSL) and `aead_aes256_gcm_rtpsize` transport — zero PC and zero capture card required.
- **Auto-pause on game close** (`OP 22 STREAM_SET_PAUSED`) with automatic resume and instant keyframe recovery when launching a game.
- **Simultaneous Game Base voice + Go Live** via the `SceDiscordDaemon` gateway bridge, controlled directly from a native **Go Live** button inside the PS5 **Discord Voice Chat** panel (Start/Stop Go Live, live status + viewer count, and Stream Quality selector — with web control fallback on `http://<ps5-ip>:8099/`).

| Go Live in Voice Chat Panel | Live Indicator Active |
| :---: | :---: |
| ![Discord Voice Chat panel — Go Live button](assets/voice-panel-go-live.png) | ![Discord Voice Chat panel — Live on Discord](assets/voice-panel-live.png) |

## Build (WSL + ps5-payload-sdk)

```bash
wsl -e bash /mnt/c/Users/RebelGiraffe/Documents/dev/ps5-discord-ng/src/build_payload.sh
```
