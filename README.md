# ps5-discord-ng

Standalone PS5 (**FW 13.20 & 13.60**) payload that enables Discord Game Base UI and two-way DAVE E2EE voice chat **without PSN**, **without country restrictions**, and **without 13.60 age-assurance gating**.

![PS5 Game Base Discord](assets/discord-gamebase.jpg)

## User Flow (No PC / No DevTools)
1. Send or autoload `out/ps5-discord-ng.elf` on your PS5.
2. On first run (no saved credentials), the PS5 shows a notification:
   `Discord NG: Open http://<ps5-ip>:8099 to sign in`
3. Open that URL on your phone or browser:
   - Scan the **Discord QR code** (rendered locally as SVG on the PS5) or tap **Open in Discord App** on your phone and confirm login — powered by Discord Remote Auth v2 (`wss://remote-auth-gateway.discord.gg/?v=2`) with RSA-2048 OAEP-SHA256 running directly on the PS5 via `libSceLibreSsl3.sprx`.
   - Or use the collapsible **Manual token** fallback.
4. Your token is encrypted at rest in `/data/discord_ng/vault.bin` (`0600`) using **AES-256-GCM** with a console-bound key derived from the PS5's `OpenPsId` + random salt, and the setup HTTP server shuts down immediately.
5. `ps5-discord-ng.elf` hooks `SceShellUI` (`Sce.Vsh.DiscordAccessor.dll.sprx`) and `ScePartyDaemon` (`NPXS40109`), then stays resident watching `SceDiscordDaemon` to patch `libdiscord.sprx + 0xd6997` (`max_dave_protocol_version = 1`) whenever a voice call starts.

To re-authenticate later, create an empty `/data/discord_ng/reauth` file (or delete `/data/discord_ng/vault.bin`) and re-run `ps5-discord-ng.elf`.

## Build (WSL + ps5-payload-sdk)

```bash
wsl -e bash /mnt/c/Users/RebelGiraffe/Documents/dev/ps5-discord-ng/src/build_payload.sh
```
