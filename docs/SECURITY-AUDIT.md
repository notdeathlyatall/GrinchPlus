# Grinch Client — Security Audit Report

Date: 2026-12-29
Scope: entire repository (C++/CMake client, Java agent, Fabric mod, loader, desktop engine, vendored libraries, build scripts, tests, docs).

> Note: The repository is a Windows x64 C++ Minecraft client for Fabric 1.21.11 (not a Java/Gradle repository). The audit covers the actual code in the tree.

## Overall verdict

**MOSTLY SAFE** — no confirmed malware, spyware, backdoor, credential/session theft, hidden telemetry, webhooks, or external network endpoints were found. The code is a Minecraft cheat/utility client that uses DLL injection, global input hooks, and JVM bytecode retransformation; these are legitimate for its design but are security-sensitive and will trigger antivirus tools. One privacy issue was found and fixed (a hardcoded developer path in a debug logger).

## Threat report

### Confirmed malware
None.

### Confirmed privacy violations
1. **Hardcoded developer path in debug logger** — `core/threads.h:42` (original).
   - Evidence: `CreateFileW(L"C:\\Users\\rey\\Downloads\\Client\\GRINCH-Client\\build\\test\\tlsboot.log", ...)`.
   - Impact: leaks a developer username/path and writes outside the documented data folder (only when `GRINCH_DEBUG` is set).
   - Confidence: high.
   - Action taken: **fixed**. The logger now writes `%TEMP%\grinch-tlsboot.log` using only `GetTempPathW`/`CreateFileW` (CRT-free), still gated on `GRINCH_DEBUG`.

### Suspicious components (legitimate for this client, not malware)
1. **Hidden PowerShell cleanup helper** — `core/util.h:138-167` (`spawnDeleteWhenExit`).
   - Spawns `powershell.exe -WindowStyle Hidden` after the game exits to delete the temporary `.exe`/`.jar` the client dropped in `%TEMP%`.
   - Only deletes the exact path passed by the client; no data collection or exfiltration. Still an anti-forensic/AV trigger.
   - Severity: LOW. Confidence: high. Recommendation: keep or replace with a native deleter; disclose in README.
2. **Global low-level keyboard/mouse hooks (external mode)** — `desktop/input.cpp:62-63`.
   - `WH_KEYBOARD_LL` / `WH_MOUSE_LL` installed process-wide. Hook only acts when Minecraft or the Grinch window is focused and forwards input to the client. No key logging or storage.
   - Severity: INFORMATIONAL / LOW. Confidence: high.
3. **Manual DLL mapping via thread hijack** — `loader/inject.cpp` (whole file), `loader/inject.h`.
   - Maps `grinch-internal.dll` into the game process without `LoadLibrary`/`CreateRemoteThread`, wipes PE headers. Expected for the internal mode.
   - Severity: INFORMATIONAL (AV/anti-cheat detection). Confidence: high.
4. **JVM attach + agent jar drop in %TEMP%** — `desktop/attach.cpp:44-119`, `agent/src/grinch/agent/Attach.java`.
   - Drops a randomly named agent JAR, attaches with `VirtualMachine.loadAgent`, deletes the JAR after the game exits.
   - Severity: INFORMATIONAL. Confidence: high.
5. **Bytecode retransformation** — `agent/src/grinch/agent/TickHook.java:27-140`.
   - Injects callbacks around `LocalPlayer.sendPosition()` and `Minecraft.runTick()` for silent aim/freecam. Only calls JDK `Consumer`s published by `Hooks.java`. No other behavior.
   - Severity: INFORMATIONAL. Confidence: high.
6. **Config "obfuscation"** — `core/client.cpp:36-45`.
   - XOR stream over local config/profile JSON keyed by config name. Comment states it is not crypto. Local only; no secrets stored.
   - Severity: INFORMATIONAL. Confidence: high.

### Network communication (all verified)
- **No HTTP/HTTPS, no webhooks, no Discord/Telegram, no analytics, no update/download mechanism** anywhere in project code or vendored libraries. Only documentation URLs exist in `docs/`.
- Loopback IPC only:
  - `core/external/ExternalGame.cpp:159-181` binds an exclusive TCP listener on `127.0.0.1` (port 7866 + 0..9).
  - `agent/src/grinch/agent/Agent.java:771-776` connects to `127.0.0.1:<port>`.
  - Traffic is game snapshots/commands (ASCII commands and binary frames) between the client UI and the agent. No external hosts.
- Minecraft server/chat traffic is only what the game itself sends through `sendChat`/`sendCommand` via the Minecraft connection (`core/interop/mcapi.cpp:1616-1626`, `Agent.java:1759-1767`).
- Debug logs go to `%LOCALAPPDATA%\Grinch\debug.log` (`core/util.h:112-132`) and `%LOCALAPPDATA%\GRINCH\guard.log` / `probe.log` (`internal/dllmain.cpp`) only when `GRINCH_DEBUG=1`; agent logs go to stdout only (`Agent.java:2086-2088`).

### "Auto send money" investigation
**No feature exists that automatically sends money, crypto, or payments to anyone.** Specifically:
- No keywords/code for wallets, crypto addresses, payment APIs, invoices, transfers, banks, or hardcoded recipients exist anywhere in the repository.
- The only automatic chat/command senders are user-configured:
  - **Auto Text** (`core/module_defs_port.cpp:359`, `modules/port_utility.cpp:500-511`): one-shot send of a user-configured string/command (default `/kit 1`) when the module is enabled by the user.
  - **Player Bypass → Auto TP** (`core/module_defs_activity.cpp:58-65`, `modules/activity_modules.cpp:324-346`): **off by default**; when the user turns it on it sends one user-configured slash command (default `/rtp`, max 128 chars, must start with `/`, count-limited) after an empty scan.
- A user could manually type `/pay <player> <amount>` into either setting on a server with an economy plugin, but nothing sends money by itself, and there is no hidden/hardcoded target or amount. Both are visible settings in the GUI.

### Security vulnerabilities / weaknesses
1. **PowerShell self-delete helper** (`core/util.h:138-167`) — LOW; hidden process, AV/EDR trigger. Kept because it serves a real cleanup purpose and does not collect/transmit data.
2. **Cheat behavior against server rules** — INFORMATIONAL/legal, not malware. Modules include kill aura, aim assist, reach, velocity, auto-crystal, etc. README states local-world use and server-permission responsibility. Servers may ban accounts using it.
3. **Vendored dependencies** — Dear ImGui, MinHook 1.3.3, nlohmann/json. No network, process, or file-exfil code in them. MinHook is old but used only for the `wglSwapBuffers` hook (`internal/gl_hook.cpp:222-236`). No remote fetch in build scripts; `CMakeLists.txt` only runs local `javac`/`jar` on repository sources.
4. **Data folder fallback** — `core/util.h:82-105` copies legacy `%LOCALAPPDATA%\DRIP` settings into `%LOCALAPPDATA%\Grinch` once without overwriting; local-only, benign.

### Unresolved findings
- No malicious behaviour remains unresolved. The PowerShell cleanup helper and global input hooks are documented above as accepted, legitimate design trade-offs; they were not removed because doing so would break temp-file cleanup / external input handling.

## Cleanup report
- Files modified:
  - `core/threads.h` — replaced hardcoded developer log path with `%TEMP%\grinch-tlsboot.log` (CRT-free, debug-only).
  - `docs/SECURITY-AUDIT.md` — this report.
- Components removed: none (no confirmed malicious component found).
- Dependencies removed: none.
- Build scripts modified: none.
- Privacy improvements: removed hardcoded user path/username; confirmed all logs are opt-in via `GRINCH_DEBUG`; confirmed no outbound external network traffic.

## Compatibility report
- Minecraft functionality preserved: all modules, GUI, HUD, keybinds, configs, friends list, activity modules, loopback IPC, and injection paths are unchanged.
- Modules affected: none.
- Authentication status: the client does not handle Microsoft/Minecraft credentials or sessions; it uses the running game's own connection. No auth code was changed.
- Multiplayer compatibility: unchanged (server communication still uses the game's `sendChat`/`sendCommand`).
- GUI and HUD status: unchanged.
- Build and test results: **not run**. This sandbox is Linux and has no CMake, Ninja, MSVC, Windows SDK, or JNI headers; the project targets Windows x64 only. The change in `core/threads.h` is small and self-contained but was not compiled here. Run `.\build.ps1` and `ctest --test-dir build-release --output-on-failure` on Windows to verify.

## Final assessment
- Network security: good — loopback-only IPC, no external endpoints, no remote config/download, no telemetry.
- Privacy: good after fix — only local config/debug files under `%LOCALAPPDATA%\Grinch` and `%TEMP%` when debugging; no clipboard, screenshot, keystroke logging, or device fingerprinting. Global input hooks read keys only to drive the client while focused.
- Dependency security: acceptable — three well-known vendored libraries, no network/build-time download or obfuscated code.
- Runtime security: sensitive by design — DLL injection, JVM attach, bytecode retransformation, PE header wiping, hidden PowerShell cleanup. These are expected for a Minecraft cheat client but will be flagged by antivirus and anti-cheat systems.
- Remaining attack surface: local loopback socket (bound to `127.0.0.1`, exclusive bind) and the normal Minecraft server connection.
- Estimated residual risk: low for data theft/privacy (no exfiltration found); high for account bans/server ToS violations and for antivirus false positives/blocking. No numeric score is given because it would be arbitrary.
- Confidence level: high for source-level network/privacy findings (whole project inspected). Medium for build verification because the project could not be compiled in this environment.
