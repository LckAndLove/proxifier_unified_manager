# Proxifier Unified Manager

面向 **macOS Proxifier v3** 和 **Windows Proxifier Standard v4** 的 Agent 技能。Mac 保留原有软件识别、代理探测和规则管理；Windows 支持从现有 PPX 生成新配置，合并域名并保留无关规则。

## 安装

两平台均可使用 Agent Skills CLI：

```bash
npx skills add LckAndLove/proxifier_unified_manager
```

macOS 也可以克隆仓库后运行 `./install.sh`，扫描并安装到本机常见客户端的技能目录。Windows 不运行该 Bash 安装脚本。

## Windows：Google 和 Antigravity 合用一条规则

应用发请求和浏览器登录都需要覆盖时，按目标域名匹配，不填程序名或安装路径。这样既能覆盖 Antigravity 独立 App，也能覆盖它打开的 Google 登录页。其他目标继续按原有配置处理。

```powershell
py -3 scripts/windows_profile.py --input "<原配置.ppx>" --output "<新配置.ppx>" `
  --preset google-antigravity --port <Clash SOCKS5 端口> --direct-app verge-mihomo.exe
```

也要让 ChatGPT、Codex 和 OpenAI API 走同一条规则？追加 `--preset openai`；GitHub 网页、API、下载、Packages 和 Copilot 则追加 `--preset github`。多个预设仍只生成一条规则。

请先核实实际端口和代理核心程序名。脚本只生成新文件，不会替换当前配置或发起登录。首次使用可省略 `--input`；合并已有条目时用 `--replace-rule` 指定旧规则名。加载、验证与回滚见 [Windows 使用指南](references/windows.md)。

## macOS

原来的本地 Python 工具保持兼容。常用命令：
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

更多见 [macOS 工作流](references/macos-workflows.md) 和 [应用及代理客户端参考](references/macos-app-patterns.md)。

## License

MIT
