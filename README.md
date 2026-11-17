# macOS Proxifier Unified Manager (`proxifier_unified_manager`)

专为 **macOS + Proxifier v3** 打造的零操心 AI Agent 技能（支持 **Antigravity / Claude Code / Codex / Cursor**，也可作为独立零依赖 CLI 工具直接运行）。

用户无需懂端口号、无需找子进程、无需手动点开 Proxifier 编辑 `.ppx` 文件——**只需告诉 AI 哪个软件或什么场景需要走代理（或直连），或者想开启代理软件的局域网共享，AI 即可全自动探测、配置、无弹窗热重载并闭环验证。**

---

## 核心解决的四大痛点

1. **自动识别并打通上游代理与局域网共享（Allow LAN）**
   - 自动扫描本机已安装的代理客户端（**Shadowrocket 小火箭、Clash Verge Rev、FlClash、Mihomo Party / Sparkle、ClashX、Surge、V2rayU、SFM sing-box、Loon、Stash**）。
   - 实时进行 `SOCKS5` / `HTTP CONNECT` 协议握手探测与本机局域网 IP、macOS 防火墙检测。
   - 对 Clash / Mihomo 系列支持通过本地控制器一键自动开启 `Allow LAN`；对小火箭 / Surge / V2rayU 等提供精确到按钮级的两步开启指引及手机/虚拟机局域网连接参数。
2. **深度穿透 macOS 多进程架构（告别“加了主程序还是连不上”）**
   - 递归解析 `.app/Contents` 全层级原生 Mach-O (`MH_EXECUTE`) 可执行文件（精准捕获隐藏在 `Frameworks/*.framework/Versions/*/Helpers/` 下的 Chromium/Electron `Helper (Renderer)`、`Codex (Service)`、`language_server`、`XPCServices` 等真实发包进程）。
   - 支持中文俗称映射（如 `电报`、`谷歌浏览器`、`英雄联盟`、`微信`、`闲鱼`）与 Spotlight 本地化应用检索，自动识别 `PATH` 命令行脚本的底层运行时（避免误把 `node`/`python3` 全局代理导致国内接口异常）。
3. **“大一统”零弹窗、零残留架构**
   - 彻底根治 Proxifier v3 因默认配置名 `default` 触发的 *"You didn't save active profile with a name"* 保存弹窗。
   - 锁定沙盒唯一主配置 `Proxifier.ppx`（`SettingsActiveProfile = "Proxifier"`），通过 `System Events` 菜单无感热重载，保持原生窗口标题 `Proxifier`，桌面与下载目录**零临时文件残留**。
4. **内置防回环死锁与防 DNS 污染护栏**
   - 自动置顶 `Localhost` 与 `Proxy Core Bypass`（强制放行所有主流代理客户端内核直连，杜绝 `Proxifier -> 代理软件 -> Proxifier` 死循环断流），默认开启远端代理 DNS 解析（`ViaProxy=true`）。

---

## 一键安装

### 方式一：通过 Agent Skills CLI 安装（推荐）
```bash
npx skills add <your-github-username>/proxifier-unified-manager
```

### 方式二：克隆仓库执行安装脚本（自动适配 Antigravity / Claude Code / Codex / Cursor）
```bash
git clone https://github.com/<your-github-username>/proxifier-unified-manager.git
cd proxifier-unified-manager
./install.sh
```

> 如本机尚未安装 Proxifier，可通过 Homebrew 一键安装：`brew install --cask proxifier`

---

## 安装后怎么用？（自然语言零操心对话示例）

装好技能后，直接对 AI 说人话即可：

- **按软件名添加代理**：“帮我把 Cursor / 电报 / Claude / Google Chrome 加进 Proxifier 代理”
- **按问题症状自动诊断**：“我在终端 `git clone` 和 `brew install` 太慢了，帮我配下规则”、“拳头客户端更新不动，帮我加速”
- **国内软件防误伤直连**：“微信 / 飞书 / 闲鱼用起来有点卡，帮我在 Proxifier 里排除掉直连”
- **开启局域网连接共享**：“帮我打开代理软件的局域网连接，我手机/虚拟机要连 Mac 的代理”
- **新机全盘自动配置**：“我刚装好 Proxifier，扫描一下我电脑上装的软件，自动把需要的代理规则配好”

---

## 命令行独立使用速查（零第三方依赖，纯 Python 3 标准库）

```bash
SCRIPT="$HOME/.agents/skills/proxifier_unified_manager/scripts/manage_rules.py"

# 1. 检测本机代理软件、局域网共享状态与开启指引（Clash/Mihomo 可自动开启 Allow LAN）
python3 "$SCRIPT" --check-lan
python3 "$SCRIPT" --enable-lan

# 2. 扫描当前 Mac 已安装的开发/AI/海外应用并给出定制初始化命令
python3 "$SCRIPT" --scan-mac

# 3. 冷启动初始化主配置（自动绑定当前在线的本地代理端口，可附带预设）
python3 "$SCRIPT" --init --with-presets core

# 4. 深度分析任意应用（支持中文名/英文名/路径/CLI）的所有子进程与套接字
python3 "$SCRIPT" --detect "Google Chrome"
python3 "$SCRIPT" --detect "电报"

# 5. 增删改查与启停规则
python3 "$SCRIPT" --list
python3 "$SCRIPT" --add --name "Cursor" --apps '*Cursor*; Cursor; "Cursor Helper"' --action Proxy
python3 "$SCRIPT" --disable "Cursor"
python3 "$SCRIPT" --enable "Cursor"
python3 "$SCRIPT" --remove "Cursor"

# 6. 切换代理软件后自动同步新端口 & 六项全链路健康自检（含自动修复）
python3 "$SCRIPT" --set-proxy --auto
python3 "$SCRIPT" --doctor --fix
```

---

## 目录结构

```text
proxifier_unified_manager/
├── SKILL.md                         # AI Agent 核心工作流与决策规范
├── scripts/
│   └── manage_rules.py              # 零依赖全功能自动化引擎（Python 3 标准库）
├── references/
│   └── macos-app-patterns.md        # macOS 多进程模型与主流代理软件局域网开启手册
├── install.sh                       # 多 AI 客户端通用一键安装脚本
├── LICENSE                          # MIT 开源协议
└── README.md                        # 使用文档
```

## License

MIT
