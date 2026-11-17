---
name: proxifier_unified_manager
description: >-
  Zero-effort macOS Proxifier rule automation and upstream proxy/LAN manager. Use whenever a Mac user
  mentions Proxifier, wants any app, game, CLI tool, browser, or domain to use or bypass a proxy, wants
  help opening local/LAN proxy connections (Allow LAN in Shadowrocket, Clash Verge, FlClash, Mihomo,
  ClashX, Surge, V2rayU, sing-box), or wants automatic diagnosis of proxy timeouts, loops, or save popups.
---

# macOS Proxifier Smart Manager (`proxifier_unified_manager`)

Zero-effort, end-to-end automation for **Proxifier v3 on macOS** powered by [manage_rules.py](./scripts/manage_rules.py). Given **any app name (Chinese, English, or nickname) or user scenario**, automatically inspect local apps/processes/ports, configure upstream proxy & LAN settings, write leak-free rules, hot-reload silently, and verify connectivity—without making the user do manual configuration.

Resolve `./scripts/manage_rules.py` and `./references/macos-app-patterns.md` relative to the directory containing this `SKILL.md` (`<SKILL_DIR>`).

---

## 1. Zero-Effort User Experience Principles

1. **Never Ask the User for Technical Details You Can Detect**:
   - Never ask the user what port their proxy uses, where an `.app` is installed, or what helper processes an app spawns. Run `--probe-proxy`, `--check-lan`, `--detect`, or `--scan-mac` to find out automatically.
2. **Single Source of Truth ("大一统" Architecture)**:
   - Master profile is strictly `~/Library/Containers/com.initex.proxifier.v3.macos/Data/Profiles/Proxifier.ppx` (`SettingsActiveProfile = "Proxifier"`), mirrored to `~/Library/Application Support/Proxifier/Profiles/Proxifier.ppx`.
   - **Never** name a profile `default`/`Default` (triggers Proxifier's unsaved-draft save modal), **never** run `open -a Proxifier <file.ppx>` (triggers document import modal), and **never** leave `.ppx` files on Desktop, Downloads, or workspaces.
3. **Built-In Anti-Loop & Remote DNS Safety**:
   - [manage_rules.py](./scripts/manage_rules.py) automatically keeps `Localhost` (`Direct`) at `#1`, `Proxy Core Bypass` (`Direct` for Shadowrocket, Clash, Mihomo, FlClash, Surge, sing-box, V2Ray, Xray, etc.) at `#2`, `Default` (`Direct`) at the bottom, and enforces remote proxy DNS (`ViaProxy=true`, `AutoModeDetection=false`).

---

## 2. Autonomous Workflows by User Intent

Set `SCRIPT="<SKILL_DIR>/scripts/manage_rules.py"`.

### Workflow 1: User Names Any App or Scenario ("让某软件走代理 / 某软件连不上 / 下载太慢")
1. **Ensure upstream proxy & master profile are ready**:
   ```bash
   python3 "$SCRIPT" --probe-proxy
   ```
   *(If no active local proxy listener is found, run `python3 "$SCRIPT" --check-lan` first—see Workflow 3.)*
2. **Deeply analyze the target app, alias, CLI, and sockets**:
   ```bash
   python3 "$SCRIPT" --detect "<UserAppOrKeyword>"
   ```
   - Automatically resolves Chinese/colloquial names (e.g., `电报` -> `Telegram`, `谷歌浏览器` -> `Google Chrome`, `拳头`/`lol` -> `Riot Client`), scans `/Applications`, `~/Applications`, `/Users/Shared`, and Spotlight (`mdfind`), extracts **all nested Mach-O `MH_EXECUTE` helper binaries** (such as Chromium/Electron `Helper (Renderer)`, `(Service)`, `language_server`), checks `PATH` CLI shebangs, and flags stalled `SYN_SENT` sockets.
3. **Apply the synthesized rule** (auto-bootstraps `Proxifier.ppx` if uninitialized):
   - For desktop/native apps:
     ```bash
     python3 "$SCRIPT" --add --name "<AppName>" --apps '<SynthesizedApps>' --action Proxy
     ```
   - For shared-runtime CLIs (`npm`, `pip`, `git`, `brew`, `docker`—avoid proxying `node`/`python3` globally; see [macos-app-patterns.md](./references/macos-app-patterns.md)):
     ```bash
     python3 "$SCRIPT" --add --name "<ServiceName>" --targets '<TargetDomains>' --action Proxy
     ```
   - Or apply a built-in curated preset when matched (`antigravity`, `codex`, `claude`, `claude-web`, `cursor`, `windsurf`, `google`, `openai-web`, `github-dev`, `docker-reg`, `telegram`, `discord`, `chrome`):
     ```bash
     python3 "$SCRIPT" --preset <preset_key>
     ```
4. **Run closed-loop verification**:
   ```bash
   python3 "$SCRIPT" --doctor
   ```

### Workflow 2: Domestic App Lagging or Needs Direct Bypass ("微信/飞书/闲鱼卡顿，不让它走代理")
1. Run `python3 "$SCRIPT" --detect "<DomesticApp>"` to capture all helper binaries and Bundle ID.
2. Pin a high-priority `Direct` rule at the top (right below `Proxy Core Bypass`, above all domain rules):
   ```bash
   python3 "$SCRIPT" --add --name "<DomesticApp>" --apps '<SynthesizedApps>' --action Direct --position top
   ```

### Workflow 3: Open Proxy Client Local Port or LAN Sharing ("怎么打开代理局域网连接 / 手机或虚拟机怎么连 Mac 代理 / 端口没开")
1. **Inspect installed proxy clients, LAN IP, firewall, and try auto-enabling LAN**:
   ```bash
   python3 "$SCRIPT" --enable-lan
   ```
   - **Clash Verge Rev / FlClash / Mihomo Party / Sparkle / ClashX**: `--enable-lan` automatically calls the local Clash/Mihomo REST controller (`PATCH /configs {"allow-lan": true}`) to turn on LAN sharing immediately with zero clicks.
   - **Shadowrocket / Surge / V2rayU / SFM / Loon / Stash**: If the toggle is sandboxed in UI, run `python3 "$SCRIPT" --check-lan --open-proxy-app` to bring the user's proxy app to the front and give the **exact 2-step menu click path** plus the ready-to-copy LAN `IP:Port` (`<Mac_LAN_IP>:<Port>`) for their phone/tablet/VM.
2. Once the port is online, sync Proxifier to it automatically:
   ```bash
   python3 "$SCRIPT" --set-proxy --auto
   ```

### Workflow 4: Fresh Mac Setup or Full-Machine Auto Configuration ("刚装好 Proxifier 帮我配好 / 扫描电脑一键配齐规则")
1. Check if `/Applications/Proxifier.app` exists; if missing, install via `brew install --cask proxifier`.
2. Audit installed apps & toolchains on this Mac:
   ```bash
   python3 "$SCRIPT" --scan-mac
   ```
3. Bootstrap `Proxifier.ppx` with the tailored presets found on this Mac:
   ```bash
   python3 "$SCRIPT" --init --with-presets <detected_preset_keys>
   python3 "$SCRIPT" --doctor --fix
   ```

### Workflow 5: Manage Existing Rules (List / Toggle / Merge / Remove / Repair)
```bash
python3 "$SCRIPT" --list
python3 "$SCRIPT" --add --name "Google" --targets "*.youtube.com" --merge
python3 "$SCRIPT" --disable "<RuleName>"
python3 "$SCRIPT" --enable "<RuleName>"
python3 "$SCRIPT" --remove "<RuleName>"
python3 "$SCRIPT" --doctor --fix
```

---

## 3. Completion Checklist

Before replying to the user:
- Confirm `python3 "$SCRIPT" --doctor` reports `HEALTHY (All 6 checks passed)`.
- If Proxifier was just installed for the first time and `SystemExtension=INACTIVE`, remind the user in one sentence to click **Allow** in `System Settings -> General -> Login Items & Extensions`.
