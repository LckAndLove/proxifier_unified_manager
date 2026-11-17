# macOS Multi-Process Routing & Proxy Client LAN Sharing Reference

## 1. Upstream Proxy Clients: Local Port & LAN Sharing Guide

When a user's proxy port is closed or LAN sharing (`Allow LAN`) is needed for VMs, containers, phones, or consoles, guide or configure based on their installed client:

| Proxy Client | Default Port(s) | Auto-API Toggle (`--enable-lan`) | Exact UI Path to Open Local Port & LAN Sharing |
| :--- | :--- | :--- | :--- |
| **Shadowrocket (小火箭)** | `1082` (Mixed SOCKS5/HTTP) | Manual UI (2 clicks) | `设置 (Settings)` → `代理 (Proxy)` → `代理共享 (Proxy Share)` → 开启 **`启用共享 (Enable Share)`**（同时开放 `127.0.0.1:1082` 与 `<LAN_IP>:1082`） |
| **Clash Verge Rev** | `7897` / `7890` (Mixed) | Supported (`PATCH /configs`) | 左侧 `设置 (Settings)` → `基础设置 / 系统设置` → 开启 **`局域网连接 (Allow LAN)`** |
| **FlClash** | `7890` (Mixed) | Supported (`PATCH /configs`) | 左侧 `工具 / 设置` → `网络 (Network)` → 开启 **`允许局域网连接 (Allow LAN)`** |
| **Mihomo Party / Sparkle** | `7890` (Mixed) | Supported (`PATCH /configs`) | 左侧 `基础设置` → 开启 **`允许局域网连接 (Allow LAN)`** |
| **ClashX / Pro / Meta** | `7890` (Mixed) | Supported (`PATCH /configs`) | 顶部菜单栏猫咪图标 → 勾选 **`允许局域网连接 (Allow Connect from LAN)`** |
| **Surge for Mac** | `6153` (SOCKS5), `6152` (HTTP) | Manual UI | `Settings` → `General / Proxy` → 勾选 **`Allow Wi-Fi Access (允许 Wi-Fi 访问)`** |
| **V2rayU** | `1080` / `10808` (SOCKS5) | Manual UI | 顶部菜单栏图标 → `偏好设置` → `Advance` → 勾选 **`开启局域网共享 (Allow LAN)`** |
| **SFM (sing-box)** | `2080` (Mixed) | Profile JSON | 编辑当前配置 `inbounds` (`mixed`)，将 `listen` 设为 `0.0.0.0` 并重载 |
| **Loon / Stash / QX** | `7222` / `7890` | Manual UI | `设置 (Settings)` → 开启 **`允许局域网访问 / 局域网共享`** |

> **macOS Firewall Note**: If `Allow LAN` is enabled (`0.0.0.0:<port>` or `<LAN_IP>:<port>`) yet external LAN devices time out, check `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`. Allow incoming connections for the proxy core binary in `System Settings -> Network -> Firewall`.

---

## 2. Intent-to-Rule Strategy Matrix (How to Route Different Workloads)

| User Requirement / Symptom | Best Routing Strategy | Why |
| :--- | :--- | :--- |
| **Electron / Chromium Desktop App** (`Cursor`, `Claude`, `Discord`, `Chrome`, `Codex`) | `--detect "<App>"` → `--add --apps ... --action Proxy` | Networking happens in deep `Helper (Renderer/Plugin/GPU)` or `(Service)` Mach-O binaries, never just the main UI binary. |
| **CLI Tool Built on Shared Runtime** (`npm`, `pnpm`, `yarn`, `pip`, `uv`, `copilot` on `node`/`python`) | `--add --targets "<registry/api domains>" --action Proxy` | Proxying `node` or `python3` globally would hijack local dev servers and domestic API calls. Target domains keep domestic traffic `Direct`. |
| **Native Standalone CLI** (`codex`, `claude`, `gh`, `rustup`, `cargo`) | Combine native binary in `--apps` + registry/API `--targets` | Covers both the CLI binary and child `curl`/`git-remote-https` helpers cleanly. |
| **Git / Homebrew / Docker Pull Slow** | Domain-targeted rules (`*.github.com`, `*.githubusercontent.com`, `*.brew.sh`, `*.ghcr.io`, `*.docker.io`) | `git`, `curl`, and container daemons also access intranet GitLab or domestic mirrors; domain rules accelerate overseas pulls without touching intranet repos. |
| **Domestic App Lagging / Captcha Loop** (`WeChat`, `Feishu`, `DingTalk`, `Xianyu`, `BaiduNetdisk`) | `--detect "<App>"` → `--add --action Direct --position top` | Pins the domestic app above all wildcard domain rules (such as `*.gstatic.com` or CDN domains) so its sockets always go `Direct`. |
| **Overseas Game / Launcher Slow** (`Steam`, `Riot Client`, `Epic`) | `--detect "<App>"` (checks `/Applications` & `/Users/Shared`) + CDN `--targets` | Captures background downloader daemons (`RiotClientServices`, `steam_osx`) plus CDN domains (`*.riotcdn.net`, `*.steamcontent.com`). |

---

## 3. Proxifier v3 macOS Sandbox & Zero-Popup Internals

1. **Sandbox Master Profile**:
   - `~/Library/Containers/com.initex.proxifier.v3.macos/Data/Profiles/Proxifier.ppx` (mirrored to `~/Library/Application Support/Proxifier/Profiles/Proxifier.ppx`).
2. **Why `SettingsActiveProfile` Must Never Be `default`**:
   - Proxifier v3 checks if the active profile name equals `"default"` (case-insensitive) and treats it as an unsaved draft, triggering *"You didn't save active profile with a name"* prompts on exit or switch. Setting `SettingsActiveProfile = "Proxifier"` permanently eliminates all save popups while keeping the window title **`Proxifier`**.
3. **Why `open -a Proxifier <file.ppx>` Is Forbidden**:
   - External file-open events trigger Cocoa's document import sheet. Always reload in-place via `System Events` clicking `File -> Load Profile -> Proxifier`.
