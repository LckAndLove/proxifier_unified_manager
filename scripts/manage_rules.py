#!/usr/bin/env python3
"""
manage_rules.py - Universal macOS Proxifier Smart Rule & Upstream Proxy Manager.

Features:
  - Cold-start bootstrap (--init) & seamless auto-bootstrap on fresh Proxifier installs
  - Installed proxy client scanner, live SOCKS5/HTTP handshake probe, LAN sharing check & auto-enabler
    (--probe-proxy, --check-lan, --enable-lan)
  - Full-Mac installed software audit (--scan-mac)
  - Deep multi-layer app analyzer (--detect): Spotlight localized search + recursive Mach-O MH_EXECUTE
    helper scanner + CLI shebang inspector + live ps/lsof socket & SYN_SENT stall detector
  - Mandatory Localhost + Upstream Proxy Core Bypass (anti-loop) + Remote DNS protection
  - Complete rule CRUD (--list, --add, --merge, --enable, --disable, --remove, --preset)
  - Zero-popup AppleScript hot reload (--reload) & SettingsActiveProfile="Proxifier" enforcement
  - 6-point health diagnostics & auto-healing (--doctor [--fix])

Pure Python 3 standard library. Zero third-party dependencies. Safe for any macOS user.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import plistlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Paths & Constants (100% Portable via ~ expansion)
# ---------------------------------------------------------------------------

PROXIFIER_APP = "/Applications/Proxifier.app"
PREF_DOMAIN = "com.initex.proxifier.v3.macos"

SANDBOX_DATA_DIR = os.path.expanduser(
    "~/Library/Containers/com.initex.proxifier.v3.macos/Data"
)
SANDBOX_PROFILES_DIR = os.path.join(SANDBOX_DATA_DIR, "Profiles")
SANDBOX_MASTER = os.path.join(SANDBOX_PROFILES_DIR, "Proxifier.ppx")

APP_SUPPORT_PROFILES_DIR = os.path.expanduser(
    "~/Library/Application Support/Proxifier/Profiles"
)
APP_SUPPORT_MASTER = os.path.join(APP_SUPPORT_PROFILES_DIR, "Proxifier.ppx")

LOCALHOST_TARGETS = "localhost; 127.0.0.1; ::1; %ComputerName%"

PROXY_CORE_BYPASS_NAME = "Proxy Core Bypass"
PROXY_CORE_BYPASS_APPS = (
    "Shadowrocket; MacPacketTunnel; *clash*; *mihomo*; *verge*; *FlClash*; "
    "*Sparkle*; *sing-box*; *SFM*; *v2ray*; *V2rayU*; *xray*; *Surge*; "
    "*Loon*; *Stash*; *Quantumult*; *nekobox*; *hysteria*; *tuic*"
)

PROTECTED_RULES = {"Localhost", PROXY_CORE_BYPASS_NAME, "Default"}

SHARED_RUNTIME_BINARIES = {
    "node", "python", "python3", "ruby", "java", "bash", "zsh", "sh", "curl", "git", "perl"
}

SKIP_HELPER_BINARIES = {
    "chrome_crashpad_handler",
    "crashpad_handler",
    "shipit",
    "squirrel",
    "electron",
    "com.github.electron",
    "rg",
    "updater",
    "installer",
    "launcher",
    "app_mode_loader",
    "web_app_shortcut_copier",
    "ksadmin",
    "ksinstall",
    "ios_webkit_debug_proxy",
}

# Known macOS Proxy Clients Catalog (for --check-lan, --enable-lan, --probe-proxy)
PROXY_CLIENTS_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "clash-verge-rev",
        "name": "Clash Verge Rev",
        "apps": ["/Applications/Clash Verge.app"],
        "proc_keywords": ["verge-mihomo", "clash-verge", "Clash Verge"],
        "default_ports": [7897, 7890],
        "config_dirs": [
            "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
        ],
        "clash_api": True,
        "lan_guide": (
            "打开 Clash Verge -> 左侧「设置 (Settings)」->「基础设置 / 系统设置」-> "
            "开启「局域网连接 (Allow LAN)」开关（默认混合端口 7897）。"
        ),
    },
    {
        "id": "flclash",
        "name": "FlClash",
        "apps": ["/Applications/FlClash.app"],
        "proc_keywords": ["FlClash", "FlClashCore"],
        "default_ports": [7890],
        "config_dirs": [
            "~/Library/Application Support/com.follow.clash",
        ],
        "clash_api": True,
        "lan_guide": (
            "打开 FlClash -> 左侧「工具 / 设置 (Tools / Settings)」->「网络 (Network)」-> "
            "开启「允许局域网连接 (Allow LAN)」（默认混合端口 7890）。"
        ),
    },
    {
        "id": "mihomo-party",
        "name": "Mihomo Party / Sparkle",
        "apps": ["/Applications/Mihomo Party.app", "/Applications/Sparkle.app"],
        "proc_keywords": ["Mihomo Party", "Sparkle", "mihomo"],
        "default_ports": [7890],
        "config_dirs": [
            "~/Library/Application Support/mihomo-party",
            "~/Library/Application Support/sparkle",
        ],
        "clash_api": True,
        "lan_guide": (
            "打开 Mihomo Party / Sparkle -> 左侧「基础设置」-> 开启「允许局域网连接 (Allow LAN)」（默认端口 7890）。"
        ),
    },
    {
        "id": "clashx",
        "name": "ClashX / ClashX Pro / ClashX Meta",
        "apps": [
            "/Applications/ClashX Pro.app",
            "/Applications/ClashX Meta.app",
            "/Applications/ClashX.app",
        ],
        "proc_keywords": ["ClashX"],
        "default_ports": [7890],
        "config_dirs": ["~/.config/clash", "~/.config/clash.meta"],
        "clash_api": True,
        "lan_guide": (
            "点击 macOS 顶部菜单栏猫咪图标 -> 勾选「允许局域网连接 (Allow Connect from LAN)」（默认端口 7890）。"
        ),
    },
    {
        "id": "shadowrocket",
        "name": "Shadowrocket (小火箭)",
        "apps": ["/Applications/Shadowrocket.app"],
        "proc_keywords": ["Shadowrocket", "MacPacket"],
        "default_ports": [1082],
        "config_dirs": [],
        "clash_api": False,
        "lan_guide": (
            "打开 Shadowrocket -> 底部/左侧「设置 (Settings)」->「代理 (Proxy)」->「代理共享 (Proxy Share)」-> "
            "开启「启用共享 (Enable Share)」（默认同时监听本机 127.0.0.1:1082 与局域网 IP:1082，支持 SOCKS5 与 HTTP）。"
        ),
    },
    {
        "id": "surge",
        "name": "Surge for Mac",
        "apps": ["/Applications/Surge.app"],
        "proc_keywords": ["Surge"],
        "default_ports": [6153, 6152],
        "config_dirs": ["~/Library/Application Support/Surge"],
        "clash_api": False,
        "lan_guide": (
            "打开 Surge ->「Settings (设置)」->「General / Proxy」-> 勾选「Allow Wi-Fi Access (允许 Wi-Fi 访问)」"
            "（默认 SOCKS5 端口 6153，HTTP 端口 6152）。"
        ),
    },
    {
        "id": "v2rayu",
        "name": "V2rayU",
        "apps": ["/Applications/V2rayU.app"],
        "proc_keywords": ["V2rayU", "v2ray", "xray"],
        "default_ports": [1080, 10808, 1087],
        "config_dirs": ["~/.V2rayU"],
        "clash_api": False,
        "lan_guide": (
            "点击顶部菜单栏 V2rayU 图标 ->「偏好设置 (Preferences)」->「Advance (高级)」-> "
            "勾选「开启局域网共享 (Allow LAN)」并保存（默认 SOCKS5 端口 1080）。"
        ),
    },
    {
        "id": "sing-box",
        "name": "SFM (sing-box for Mac)",
        "apps": ["/Applications/SFM.app"],
        "proc_keywords": ["SFM", "sing-box"],
        "default_ports": [2080, 7890, 1080],
        "config_dirs": [],
        "clash_api": False,
        "lan_guide": (
            "打开 SFM -> 编辑当前 Profile 的 `inbounds`（mixed 类型），将 `listen` 设为 `0.0.0.0`（或 `::`），"
            "端口设为 `2080` 并重新启用开关。"
        ),
    },
    {
        "id": "loon-stash",
        "name": "Loon / Stash / Quantumult X",
        "apps": [
            "/Applications/Loon.app",
            "/Applications/Stash.app",
            "/Applications/Quantumult X.app",
        ],
        "proc_keywords": ["Loon", "Stash", "Quantumult"],
        "default_ports": [7222, 7890, 1080],
        "config_dirs": [],
        "clash_api": False,
        "lan_guide": (
            "打开软件「设置 (Settings)」-> 开启「允许局域网访问 / HTTP & SOCKS5 局域网共享」，并确认本地监听端口号。"
        ),
    },
]

COMMON_PROXY_PORTS = [7897, 1082, 7890, 7891, 6153, 6152, 1080, 10808, 2080, 7222]

# Bilingual / Colloquial App & Scenario Aliases for --detect
QUERY_ALIASES: Dict[str, Dict[str, Any]] = {
    "电报": {"search": "Telegram", "preset": "telegram"},
    "纸飞机": {"search": "Telegram", "preset": "telegram"},
    "telegram": {"search": "Telegram", "preset": "telegram"},
    "tg": {"search": "Telegram", "preset": "telegram"},
    "谷歌浏览器": {"search": "Google Chrome", "preset": "chrome"},
    "chrome": {"search": "Google Chrome", "preset": "chrome"},
    "火狐": {"search": "Firefox"},
    "微信": {"search": "WeChat", "recommended_action": "Direct"},
    "企业微信": {"search": "企业微信", "recommended_action": "Direct"},
    "企微": {"search": "企业微信", "recommended_action": "Direct"},
    "飞书": {"search": "Feishu", "recommended_action": "Direct"},
    "钉钉": {"search": "DingTalk", "recommended_action": "Direct"},
    "闲鱼": {"search": "闲鱼", "recommended_action": "Direct"},
    "百度网盘": {"search": "BaiduNetdisk", "recommended_action": "Direct"},
    "夸克": {"search": "Quark", "recommended_action": "Direct"},
    "迅雷": {"search": "Thunder", "recommended_action": "Direct"},
    "英雄联盟": {
        "search": "League of Legends",
        "extra_paths": ["/Users/Shared/Riot Games/Riot Client.app"],
        "targets": "*.riotcdn.net; *.riotgames.com; *.leagueoflegends.com",
    },
    "lol": {
        "search": "League of Legends",
        "extra_paths": ["/Users/Shared/Riot Games/Riot Client.app"],
        "targets": "*.riotcdn.net; *.riotgames.com; *.leagueoflegends.com",
    },
    "拳头": {
        "search": "Riot Client",
        "extra_paths": ["/Users/Shared/Riot Games/Riot Client.app"],
        "targets": "*.riotcdn.net; *.riotgames.com",
    },
    "valorant": {
        "search": "Riot Client",
        "extra_paths": ["/Users/Shared/Riot Games/Riot Client.app"],
        "targets": "*.riotcdn.net; *.riotgames.com; *.playvalorant.com",
    },
    "瓦罗兰特": {
        "search": "Riot Client",
        "extra_paths": ["/Users/Shared/Riot Games/Riot Client.app"],
        "targets": "*.riotcdn.net; *.riotgames.com; *.playvalorant.com",
    },
    "docker": {
        "search": "Docker",
        "targets": "*.docker.io; registry-1.docker.io; *.docker.com; *.ghcr.io; *.gcr.io; *.quay.io; *.k8s.io",
    },
    "orbstack": {
        "search": "OrbStack",
        "targets": "*.docker.io; registry-1.docker.io; *.docker.com; *.ghcr.io; *.gcr.io; *.quay.io",
    },
    "brew": {
        "search": "brew",
        "targets": "*.brew.sh; brew.sh; *.ghcr.io; ghcr.io; *.githubusercontent.com; *.github.com",
    },
    "homebrew": {
        "search": "brew",
        "targets": "*.brew.sh; brew.sh; *.ghcr.io; ghcr.io; *.githubusercontent.com; *.github.com",
    },
    "github": {
        "search": "gh",
        "preset": "github-dev",
        "targets": "*.github.com; github.com; *.githubusercontent.com; *.githubassets.com; *.githubcopilot.com; *.ghcr.io",
    },
    "codex": {"search": "Codex", "preset": "codex"},
    "chatgpt": {"search": "ChatGPT", "preset": "codex"},
    "claude": {"search": "Claude", "preset": "claude"},
    "cursor": {"search": "Cursor", "preset": "cursor"},
    "antigravity": {"search": "Antigravity", "preset": "antigravity"},
}

# Curated Presets
PRESETS: Dict[str, Dict[str, str]] = {
    "antigravity": {
        "name": "Antigravity",
        "apps": "*Antigravity*; *antigravity*; language_server*",
        "action": "Proxy",
        "desc": "Google Antigravity IDE & language_server backend",
    },
    "codex": {
        "name": "Codex & ChatGPT",
        "apps": '*codex*; *Codex*; "Codex (Service)"; "Codex (Renderer)"; ChatGPT; "ChatGPT Helper"; *SkyComputerUse*; "Codex Computer Use"',
        "action": "Proxy",
        "desc": "OpenAI Codex CLI, Codex desktop services & ChatGPT macOS app",
    },
    "claude": {
        "name": "Claude",
        "apps": '*Claude*; Claude; "Claude Helper"; "Claude Helper (Renderer)"; "Claude Helper (GPU)"; "Claude Helper (Plugin)"; com.anthropic.claudefordesktop',
        "action": "Proxy",
        "desc": "Anthropic Claude desktop app & Claude Code CLI",
    },
    "claude-web": {
        "name": "Claude & Anthropic Web",
        "targets": "*.claude.ai; claude.ai; *.anthropic.com; anthropic.com; *.anthropicusercontent.com",
        "action": "Proxy",
        "desc": "Anthropic & Claude API/Web domains",
    },
    "cursor": {
        "name": "Cursor",
        "apps": '*Cursor*; Cursor; "Cursor Helper"; "Cursor Helper (Renderer)"; "Cursor Helper (GPU)"; "Cursor Helper (Plugin)"',
        "action": "Proxy",
        "desc": "Cursor AI IDE & Electron helpers",
    },
    "windsurf": {
        "name": "Windsurf",
        "apps": '*Windsurf*; Windsurf; "Windsurf Helper"; "Windsurf Helper (Renderer)"; "Windsurf Helper (Plugin)"; language_server*',
        "action": "Proxy",
        "desc": "Windsurf AI IDE & language server",
    },
    "google": {
        "name": "Google",
        "targets": "*.google.com; google.com; *.googleapis.com; *.googleusercontent.com; *.gstatic.com; *.googlevideo.com; *.gvt1.com",
        "action": "Proxy",
        "desc": "Google / Gemini / Google APIs / YouTube media domains",
    },
    "openai-web": {
        "name": "OpenAI & ChatGPT Web",
        "targets": "*.openai.com; openai.com; *.chatgpt.com; chatgpt.com; *.oaistatic.com; oaistatic.com; *.oaiusercontent.com; oaiusercontent.com; *.auth0.com",
        "action": "Proxy",
        "desc": "OpenAI & ChatGPT web/API domains",
    },
    "github-dev": {
        "name": "GitHub & Dev Toolchains",
        "targets": "*.github.com; github.com; *.githubusercontent.com; *.githubassets.com; *.githubcopilot.com; *.ghcr.io; ghcr.io; *.brew.sh; brew.sh; *.crates.io; *.rust-lang.org",
        "action": "Proxy",
        "desc": "GitHub, Copilot, GHCR, Homebrew & Rust Crates domains",
    },
    "docker-reg": {
        "name": "Container Registries",
        "targets": "*.docker.io; registry-1.docker.io; auth.docker.io; *.docker.com; *.ghcr.io; *.gcr.io; *.quay.io; *.k8s.io",
        "action": "Proxy",
        "desc": "Docker Hub, GHCR, GCR, Quay & Kubernetes image registries",
    },
    "telegram": {
        "name": "Telegram",
        "apps": '*Telegram*; "Telegram Helper"; ru.keepcoder.Telegram; Telegram',
        "action": "Proxy",
        "desc": "Telegram macOS client",
    },
    "discord": {
        "name": "Discord",
        "apps": '*Discord*; Discord; "Discord Helper"; "Discord Helper (Renderer)"; "Discord Helper (GPU)"; "Discord Helper (Plugin)"',
        "action": "Proxy",
        "desc": "Discord client & Electron helpers",
    },
    "chrome": {
        "name": "Google Chrome",
        "apps": '"*Google Chrome*"; "Google Chrome"; "Google Chrome Helper"; "Google Chrome Helper (Renderer)"; "Google Chrome Helper (GPU)"; "Google Chrome Helper (Plugin)"; "Google Chrome Helper (Alerts)"; com.google.Chrome',
        "action": "Proxy",
        "desc": "Google Chrome browser & all Chromium helper processes",
    },
}

CORE_PRESET_KEYS = [
    "antigravity",
    "google",
    "codex",
    "openai-web",
    "claude",
    "claude-web",
    "github-dev",
    "telegram",
]

# Full-Mac Audit Catalog (for --scan-mac)
MAC_AUDIT_CATALOG: List[Tuple[str, str, Optional[str], str]] = [
    ("Antigravity", "/Applications/Antigravity.app", "antigravity", "AI Coding IDE"),
    ("Cursor", "/Applications/Cursor.app", "cursor", "AI Coding IDE"),
    ("Windsurf", "/Applications/Windsurf.app", "windsurf", "AI Coding IDE"),
    ("ChatGPT", "/Applications/ChatGPT.app", "codex", "AI Assistant"),
    ("Codex", "/Applications/Codex.app", "codex", "AI Coding Agent"),
    ("Claude", "/Applications/Claude.app", "claude", "AI Assistant"),
    ("Google Chrome", "/Applications/Google Chrome.app", "chrome", "Browser"),
    ("Arc", "/Applications/Arc.app", None, "Browser"),
    ("Telegram", "/Applications/Telegram.app", "telegram", "Messenger"),
    ("Discord", "/Applications/Discord.app", "discord", "Messenger"),
    ("Slack", "/Applications/Slack.app", None, "Messenger"),
    ("WhatsApp", "/Applications/WhatsApp.app", None, "Messenger"),
    ("Docker Desktop", "/Applications/Docker.app", "docker-reg", "Containers"),
    ("OrbStack", "/Applications/OrbStack.app", "docker-reg", "Containers & VMs"),
    ("Steam", "/Applications/Steam.app", None, "Gaming"),
    ("Figma", "/Applications/Figma.app", None, "Design"),
    ("Notion", "/Applications/Notion.app", None, "Productivity"),
    ("Spotify", "/Applications/Spotify.app", None, "Media"),
]


# ---------------------------------------------------------------------------
# Network, Mach-O & LAN Helpers
# ---------------------------------------------------------------------------

def get_mac_lan_ip() -> str:
    """Detect primary LAN IPv4 address on macOS."""
    for iface in ("en0", "en1", "en2"):
        res = subprocess.run(
            ["ipconfig", "getifaddr", iface], capture_output=True, text=True
        )
        ip = res.stdout.strip()
        if res.returncode == 0 and ip and not ip.startswith("127."):
            return ip
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("223.5.5.5", 53))
        ip = sock.getsockname()[0]
        if not ip.startswith("127.") and not ip.startswith("198.18."):
            return ip
    except Exception:
        pass
    finally:
        sock.close()
    return ""


def get_macos_firewall_status() -> str:
    fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if not os.path.exists(fw_bin):
        return "Unknown"
    res = subprocess.run([fw_bin, "--getglobalstate"], capture_output=True, text=True)
    out = res.stdout.strip()
    if "enabled" in out.lower():
        return "ENABLED (Check incoming LAN permissions if external devices fail to connect)"
    if "disabled" in out.lower():
        return "DISABLED (Unrestricted LAN access)"
    return out or "Unknown"


def is_macho_executable(filepath: str) -> bool:
    """Return True strictly for native Mach-O MH_EXECUTE binaries (excluding .dylib/.bundle)."""
    if filepath.endswith((".dylib", ".so", ".a", ".plist", ".png", ".icns", ".nib", ".strings")):
        return False
    try:
        with open(filepath, "rb") as f:
            hdr = f.read(32)
        if len(hdr) < 16:
            return False
        magic = hdr[:4]
        if magic == b"\xcf\xfa\xed\xfe":  # MH_MAGIC_64 LE
            filetype = struct.unpack("<I", hdr[12:16])[0]
            return filetype == 2  # MH_EXECUTE
        if magic == b"\xfe\xed\xfa\xcf":  # MH_MAGIC_64 BE
            filetype = struct.unpack(">I", hdr[12:16])[0]
            return filetype == 2
        if magic == b"\xce\xfa\xed\xfe":  # MH_MAGIC LE
            filetype = struct.unpack("<I", hdr[12:16])[0]
            return filetype == 2
        if magic == b"\xca\xfe\xba\xbe" and len(hdr) >= 28:  # FAT_MAGIC BE
            narch = struct.unpack(">I", hdr[4:8])[0]
            if 1 <= narch <= 8:
                offset = struct.unpack(">I", hdr[16:20])[0]
                with open(filepath, "rb") as f2:
                    f2.seek(offset)
                    sub = f2.read(16)
                if len(sub) == 16 and sub[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
                    filetype = struct.unpack("<I", sub[12:16])[0]
                    return filetype == 2
        return False
    except Exception:
        return False


def inspect_cli_shebang(filepath: str) -> Optional[str]:
    try:
        with open(filepath, "rb") as f:
            first = f.readline(128)
        if first.startswith(b"#!"):
            line = first.decode("utf-8", "replace").strip()
            for rt in ("node", "python3", "python", "ruby", "deno", "bun", "bash", "sh"):
                if rt in line:
                    return rt
            return line
    except Exception:
        pass
    return None


def test_socks5(host: str, port: int, timeout: float = 1.2) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        return len(resp) == 2 and resp[0] == 0x05 and resp[1] != 0xFF
    except Exception:
        return False
    finally:
        sock.close()


def test_http_proxy(host: str, port: int, timeout: float = 1.5) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        req = (
            b"CONNECT www.apple.com:443 HTTP/1.1\r\n"
            b"Host: www.apple.com:443\r\n"
            b"Proxy-Connection: close\r\n\r\n"
        )
        sock.sendall(req)
        resp = sock.recv(64)
        return resp.startswith(b"HTTP/1.")
    except Exception:
        return False
    finally:
        sock.close()


def test_e2e_via_proxy(
    host: str,
    port: int,
    proxy_type: str = "SOCKS5",
    target_host: str = "www.gstatic.com",
    target_port: int = 443,
    timeout: float = 4.0,
) -> Tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        ptype = proxy_type.upper()
        if ptype == "SOCKS5":
            sock.sendall(b"\x05\x01\x00")
            greet = sock.recv(2)
            if greet != b"\x05\x00":
                return False, f"SOCKS5 auth rejected ({greet!r})"
            host_bytes = target_host.encode("ascii")
            req = (
                b"\x05\x01\x00\x03"
                + struct.pack("B", len(host_bytes))
                + host_bytes
                + struct.pack("!H", target_port)
            )
            sock.sendall(req)
            rep = sock.recv(10)
            if len(rep) < 2 or rep[1] != 0x00:
                code = rep[1] if len(rep) >= 2 else -1
                return False, f"SOCKS5 connect failed (code={code})"
        else:
            connect_req = (
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n\r\n"
            ).encode("ascii")
            sock.sendall(connect_req)
            resp = sock.recv(256)
            if b" 200 " not in resp:
                first_line = resp.split(b"\r\n")[0].decode("utf-8", "replace")
                return False, f"HTTP CONNECT failed ({first_line})"

        ctx = ssl.create_default_context()
        with ctx.wrap_socket(sock, server_hostname=target_host) as tls_sock:
            tls_sock.sendall(
                f"HEAD /generate_204 HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
            )
            http_resp = tls_sock.recv(128)
            if http_resp.startswith(b"HTTP/1."):
                status_line = http_resp.split(b"\r\n")[0].decode("utf-8", "replace")
                return True, f"{target_host}:{target_port} -> {status_line}"
            return False, "Empty HTTPS response over tunnel"
    except Exception as e:
        return False, str(e)
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Proxy Client Discovery, LAN Sharing Check & Auto-Enabler
# ---------------------------------------------------------------------------

def match_proxy_client_by_proc(proc_name: str) -> Optional[Dict[str, Any]]:
    low = proc_name.lower()
    for client in PROXY_CLIENTS_CATALOG:
        for kw in client["proc_keywords"]:
            if kw.lower() in low:
                return client
    return None


def scan_listening_sockets() -> List[Dict[str, Any]]:
    """Return parsed TCP LISTEN entries from lsof."""
    entries: List[Dict[str, Any]] = []
    try:
        out = subprocess.check_output(
            ["lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return entries

    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd, pid = parts[0], parts[1]
        addr_field = parts[8]
        m = re.match(r"^(.*):(\d+)$", addr_field)
        if not m:
            continue
        bind_host, port_str = m.group(1), m.group(2)
        entries.append(
            {
                "cmd": cmd,
                "pid": pid,
                "bind_host": bind_host,
                "port": int(port_str),
            }
        )
    return entries


def probe_local_proxies() -> List[Dict[str, Any]]:
    """Discover and handshake-verify active local proxy listeners, including LAN status."""
    lan_ip = get_mac_lan_ip()
    raw_listeners = scan_listening_sockets()
    by_port: Dict[int, Dict[str, Any]] = {}

    for item in raw_listeners:
        port = item["port"]
        if port in (9090, 9097, 6170, 6171):
            continue
        client = match_proxy_client_by_proc(item["cmd"])
        if client is None and port not in COMMON_PROXY_PORTS:
            continue

        bh = item["bind_host"]
        is_wildcard = bh in ("*", "0.0.0.0", "[::]")
        is_lan_bind = is_wildcard or (lan_ip and bh == lan_ip)
        is_local_bind = is_wildcard or bh in ("127.0.0.1", "[::1]")

        rec = by_port.setdefault(
            port,
            {
                "host": "127.0.0.1",
                "port": port,
                "process": client["name"] if client else item["cmd"],
                "client_id": client["id"] if client else "",
                "pid": item["pid"],
                "known_client": client is not None,
                "binds": set(),
                "lan_enabled": False,
                "local_enabled": False,
            },
        )
        rec["binds"].add(bh)
        if is_lan_bind:
            rec["lan_enabled"] = True
        if is_local_bind:
            rec["local_enabled"] = True
        if client and not rec["known_client"]:
            rec["process"] = client["name"]
            rec["client_id"] = client["id"]
            rec["known_client"] = True

    for port in COMMON_PROXY_PORTS:
        if port not in by_port:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.25)
            try:
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    by_port[port] = {
                        "host": "127.0.0.1",
                        "port": port,
                        "process": "Local Proxy Listener",
                        "client_id": "",
                        "pid": "-",
                        "known_client": False,
                        "binds": {"127.0.0.1"},
                        "lan_enabled": bool(
                            lan_ip and _can_connect_tcp(lan_ip, port, 0.25)
                        ),
                        "local_enabled": True,
                    }
            finally:
                sock.close()

    verified: List[Dict[str, Any]] = []
    for port, info in by_port.items():
        socks5_ok = test_socks5("127.0.0.1", port)
        http_ok = test_http_proxy("127.0.0.1", port)
        if not socks5_ok and not http_ok:
            continue
        protocols = []
        if socks5_ok:
            protocols.append("SOCKS5")
        if http_ok:
            protocols.append("HTTPS")
        preferred_type = "SOCKS5" if socks5_ok else "HTTPS"
        rank = (
            0 if (info["known_client"] and socks5_ok) else
            1 if (info["known_client"] and http_ok) else
            2 if (port in COMMON_PROXY_PORTS and socks5_ok) else
            3
        )
        port_pref = COMMON_PROXY_PORTS.index(port) if port in COMMON_PROXY_PORTS else 99
        verified.append(
            {
                "host": "127.0.0.1",
                "port": port,
                "type": preferred_type,
                "protocols": protocols,
                "process": info["process"],
                "client_id": info["client_id"],
                "pid": info["pid"],
                "lan_enabled": info["lan_enabled"],
                "lan_endpoint": f"{lan_ip}:{port}" if (info["lan_enabled"] and lan_ip) else "",
                "binds": sorted(info["binds"]),
                "_sort": (rank, port_pref, port),
            }
        )

    verified.sort(key=lambda x: x["_sort"])
    for v in verified:
        v.pop("_sort", None)
    return verified


def _can_connect_tcp(host: str, port: int, timeout: float = 0.4) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    finally:
        s.close()


def detect_installed_proxy_clients() -> List[Dict[str, Any]]:
    installed: List[Dict[str, Any]] = []
    try:
        ps_out = subprocess.check_output(
            ["ps", "-axo", "comm"], text=True, stderr=subprocess.DEVNULL
        )
    except Exception:
        ps_out = ""

    for client in PROXY_CLIENTS_CATALOG:
        found_app = None
        for ap in client["apps"]:
            if os.path.isdir(ap):
                found_app = ap
                break
        running = any(
            kw.lower() in ps_out.lower() for kw in client["proc_keywords"]
        )
        if found_app or running:
            installed.append(
                {
                    **client,
                    "installed_app": found_app or "(CLI / Background Core)",
                    "running": running,
                }
            )
    return installed


def try_enable_clash_lan_via_api(installed_clients: List[Dict[str, Any]]) -> Tuple[bool, str]:
    """Attempt to enable allow-lan via Clash/Mihomo External Controller REST API."""
    candidate_controllers: List[Tuple[str, str]] = []

    # Scan YAML configs for external-controller and secret
    for cl in installed_clients:
        if not cl.get("clash_api"):
            continue
        for cdir in cl.get("config_dirs", []):
            exp_dir = os.path.expanduser(cdir)
            if not os.path.isdir(exp_dir):
                continue
            for yml in glob.glob(os.path.join(exp_dir, "*.yaml")) + glob.glob(
                os.path.join(exp_dir, "*.yml")
            ):
                try:
                    content = open(yml, "r", encoding="utf-8", errors="ignore").read()
                    m_ctrl = re.search(
                        r"^external-controller:\s*['\"]?([0-9.:]+)['\"]?",
                        content,
                        re.MULTILINE,
                    )
                    m_sec = re.search(
                        r"^secret:\s*['\"]?([^\s'\"]*)['\"]?",
                        content,
                        re.MULTILINE,
                    )
                    if m_ctrl:
                        addr = m_ctrl.group(1).strip()
                        if addr.startswith(":"):
                            addr = "127.0.0.1" + addr
                        elif addr.startswith("0.0.0.0:"):
                            addr = "127.0.0.1:" + addr.split(":", 1)[1]
                        sec = m_sec.group(1).strip() if m_sec else ""
                        candidate_controllers.append((addr, sec))
                except Exception:
                    pass

    for fallback_port in (9097, 9090):
        candidate_controllers.append((f"127.0.0.1:{fallback_port}", ""))

    seen: Set[Tuple[str, str]] = set()
    for addr, sec in candidate_controllers:
        if (addr, sec) in seen:
            continue
        seen.add((addr, sec))
        url = f"http://{addr}/configs"
        payload = json.dumps({"allow-lan": True, "bind-address": "*"}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if sec:
            headers["Authorization"] = f"Bearer {sec}"
        req = urllib.request.Request(url, data=payload, headers=headers, method="PATCH")
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status in (200, 204):
                    return True, f"Enabled `allow-lan: true` live via Clash API ({addr})"
        except Exception:
            continue
    return False, "No unauthenticated/discoverable Clash REST controller responded"


def run_check_or_enable_lan(enable_lan: bool = False, open_app: bool = False) -> None:
    lan_ip = get_mac_lan_ip()
    fw_status = get_macos_firewall_status()
    installed = detect_installed_proxy_clients()
    listeners = probe_local_proxies()

    print("=== macOS Upstream Proxy & LAN Sharing Inspector ===")
    print(f"Mac LAN IP        : {lan_ip or '(Not connected to LAN/Wi-Fi)'}")
    print(f"macOS Firewall    : {fw_status}")

    print(f"\n[1] Installed Proxy Clients ({len(installed)} detected):")
    if installed:
        for cl in installed:
            st = "RUNNING" if cl["running"] else "STOPPED"
            print(f"  - {cl['name']:<32} [{st}]  Path: {cl['installed_app']}")
    else:
        print("  ! No mainstream macOS proxy app detected in /Applications.")

    if enable_lan:
        already_lan = [l for l in listeners if l["lan_enabled"]]
        if already_lan:
            top = already_lan[0]
            print(
                f"\n[Auto-LAN] LAN connection is ALREADY ENABLED on {top['process']} "
                f"({lan_ip}:{top['port']} / 127.0.0.1:{top['port']})."
            )
        else:
            ok, msg = try_enable_clash_lan_via_api(installed)
            if ok:
                print(f"\n[Auto-LAN] SUCCESS: {msg}")
                time.sleep(0.5)
                listeners = probe_local_proxies()
            else:
                print(f"\n[Auto-LAN] Automatic API toggle unavailable ({msg}).")

    print("\n[2] Active Proxy Ports & LAN Status:")
    if listeners:
        for l in listeners:
            protos = "/".join(l["protocols"])
            binds_str = ", ".join(l["binds"])
            if l["lan_enabled"]:
                lan_badge = (
                    f"LAN ENABLED -> Other devices can use {lan_ip}:{l['port']} ({protos})"
                    if lan_ip
                    else f"LAN ENABLED (bound to {binds_str})"
                )
            else:
                lan_badge = "LOCAL ONLY (127.0.0.1 only — LAN sharing is OFF)"
            print(
                f"  * 127.0.0.1:{l['port']} ({protos})  [{l['process']}]"
            )
            print(f"    Bind: {binds_str}  |  {lan_badge}")
    else:
        print("  ! ZERO active local SOCKS5/HTTP proxy ports listening right now.")

    # Print actionable client-specific guidance if LAN is off or no port is listening
    need_guide = (not listeners) or (not any(l["lan_enabled"] for l in listeners))
    if need_guide and installed:
        print("\n[3] How to Enable Local Port & LAN Sharing for Your Installed Client:")
        for cl in installed:
            print(f"  -> [{cl['name']}]:")
            print(f"     {cl['lan_guide']}")
            if open_app and os.path.isdir(cl["installed_app"]):
                subprocess.run(["open", "-a", cl["installed_app"]], check=False)
                print(f"     (Opened {cl['installed_app']} for you)")
    elif listeners and any(l["lan_enabled"] for l in listeners) and lan_ip:
        best = next(l for l in listeners if l["lan_enabled"])
        print("\n[3] Ready-to-Use Connection Details:")
        print(f"  - For Proxifier on this Mac : 127.0.0.1 : {best['port']} ({best['type']})")
        print(f"  - For LAN Devices (Phone/VM): {lan_ip} : {best['port']} ({'/'.join(best['protocols'])})")


# ---------------------------------------------------------------------------
# Full-Mac Installed Software Audit (--scan-mac)
# ---------------------------------------------------------------------------

def run_scan_mac() -> None:
    print("=== Full Mac Software & Toolchain Proxy Audit (--scan-mac) ===")
    found_apps: List[Tuple[str, str, Optional[str], str]] = []
    for label, path, preset_key, category in MAC_AUDIT_CATALOG:
        if os.path.isdir(path):
            found_apps.append((label, path, preset_key, category))

    # Riot Games check in /Users/Shared
    if os.path.isdir("/Users/Shared/Riot Games/Riot Client.app"):
        found_apps.append(("Riot Client", "/Users/Shared/Riot Games/Riot Client.app", None, "Gaming"))

    print(f"\n[1] Installed Desktop Apps Commonly Needing Proxy ({len(found_apps)} found):")
    suggested_presets: List[str] = []
    for label, path, pkey, cat in found_apps:
        ptag = f"preset: {pkey}" if pkey else f"use: --detect '{label}'"
        print(f"  - [{cat:<14}] {label:<18} ({path}) -> {ptag}")
        if pkey and pkey not in suggested_presets:
            suggested_presets.append(pkey)

    cli_tools = [
        ("git", "github-dev", "Git HTTPS clone/push to GitHub"),
        ("gh", "github-dev", "GitHub CLI"),
        ("brew", "github-dev", "Homebrew formula/bottle downloads"),
        ("codex", "codex", "OpenAI Codex CLI"),
        ("claude", "claude", "Anthropic Claude Code CLI"),
        ("copilot", "github-dev", "GitHub Copilot CLI"),
        ("cargo", "github-dev", "Rust crates.io downloads"),
        ("docker", "docker-reg", "Container image pulls"),
    ]
    found_clis = []
    for cmd, pkey, desc in cli_tools:
        w = shutil.which(cmd)
        if w:
            found_clis.append((cmd, w, pkey, desc))
            if pkey and pkey not in suggested_presets:
                suggested_presets.append(pkey)

    print(f"\n[2] Installed CLI Toolchains ({len(found_clis)} found):")
    for cmd, w, pkey, desc in found_clis:
        print(f"  - {cmd:<10} ({w}) -> preset: {pkey} ({desc})")

    if "google" not in suggested_presets and any(
        x[2] in ("antigravity", "chrome") for x in found_apps
    ):
        suggested_presets.insert(0, "google")

    if suggested_presets:
        joined = ",".join(suggested_presets)
        print("\n[3] One-Command Tailored Setup for This Mac:")
        print(f"  python3 {os.path.abspath(__file__)} --init --with-presets {joined}")


# ---------------------------------------------------------------------------
# Deep Multi-Layer App & Scenario Detector (--detect)
# ---------------------------------------------------------------------------

def inspect_app_bundle_deep(app_path: str) -> Dict[str, Any]:
    """Recursively discover Bundle ID and all native Mach-O MH_EXECUTE binaries inside .app."""
    info: Dict[str, Any] = {
        "app_path": app_path,
        "bundle_id": "",
        "main_exec": "",
        "binaries": [],
    }
    plist_path = os.path.join(app_path, "Contents", "Info.plist")
    if os.path.isfile(plist_path):
        try:
            with open(plist_path, "rb") as f:
                pl = plistlib.load(f)
            info["bundle_id"] = str(pl.get("CFBundleIdentifier", "")).strip()
            info["main_exec"] = str(pl.get("CFBundleExecutable", "")).strip()
        except Exception:
            pass

    contents_dir = os.path.join(app_path, "Contents")
    bins: List[str] = []
    if os.path.isdir(contents_dir):
        for dirpath, _, filenames in os.walk(contents_dir):
            parent_base = os.path.basename(dirpath)
            # Only check executable-bearing directories for speed and precision
            if parent_base not in ("MacOS", "Helpers", "Resources", "bin"):
                continue
            for fn in sorted(filenames):
                if fn.lower() in SKIP_HELPER_BINARIES:
                    continue
                fp = os.path.join(dirpath, fn)
                if os.path.isfile(fp) and os.access(fp, os.X_OK) and is_macho_executable(fp):
                    if fn not in bins:
                        bins.append(fn)
    info["binaries"] = bins
    return info


def find_matching_app_bundles(
    keyword: str, extra_paths: Optional[List[str]] = None
) -> Tuple[List[str], List[str]]:
    exact_found: List[str] = []
    fuzzy_found: List[str] = []

    def _add(target_list: List[str], p: str) -> None:
        ap = os.path.abspath(p)
        if (
            os.path.isdir(ap)
            and ap.endswith(".app")
            and ap not in exact_found
            and ap not in fuzzy_found
        ):
            target_list.append(ap)

    if keyword.endswith(".app") and os.path.isdir(keyword):
        _add(exact_found, keyword)
        return exact_found, []

    if extra_paths:
        for ep in extra_paths:
            _add(exact_found, ep)

    kw_low = keyword.lower()
    roots = [
        "/Applications",
        os.path.expanduser("~/Applications"),
        "/Users/Shared",
    ]
    for r in roots:
        if not os.path.isdir(r):
            continue
        for pat in (os.path.join(r, "*.app"), os.path.join(r, "*", "*.app")):
            for app in sorted(glob.glob(pat)):
                bname = os.path.basename(app)[:-4].lower()
                if bname == kw_low:
                    _add(exact_found, app)
                    continue
                if kw_low in bname:
                    _add(fuzzy_found, app)
                    continue
                plist_p = os.path.join(app, "Contents", "Info.plist")
                if os.path.isfile(plist_p):
                    try:
                        with open(plist_p, "rb") as f:
                            pl = plistlib.load(f)
                        bid = str(pl.get("CFBundleIdentifier", "")).lower()
                        exe = str(pl.get("CFBundleExecutable", "")).lower()
                        dname = str(pl.get("CFBundleDisplayName", "")).lower()
                        if exe == kw_low or dname == kw_low:
                            _add(exact_found, app)
                        elif kw_low in bid or kw_low in exe or (dname and kw_low in dname):
                            _add(fuzzy_found, app)
                    except Exception:
                        pass

    if not exact_found and not fuzzy_found and re.match(r"^[\w\u4e00-\u9fff .+-]+$", keyword):
        safe_kw = keyword.replace('"', "").replace("'", "")
        md_query = (
            f'kMDItemKind == "Application" && '
            f'(kMDItemDisplayName == "*{safe_kw}*"cd || kMDItemFSName == "*{safe_kw}*"cd)'
        )
        try:
            md_out = subprocess.check_output(
                ["mdfind", md_query], text=True, stderr=subprocess.DEVNULL, timeout=2.5
            )
            for line in md_out.splitlines():
                p = line.strip()
                if p.endswith(".app") and "/Library/Containers/" not in p:
                    _add(fuzzy_found, p)
        except Exception:
            pass

    if exact_found:
        return exact_found[:4], fuzzy_found[:4]
    return fuzzy_found[:4], []


def detect_app_processes(raw_query: str) -> None:
    q_clean = raw_query.strip()
    alias_meta = QUERY_ALIASES.get(q_clean.lower(), {})
    search_term = alias_meta.get("search", q_clean)
    extra_paths = alias_meta.get("extra_paths", [])
    preset_hint = alias_meta.get("preset")
    targets_hint = alias_meta.get("targets")
    action_hint = alias_meta.get("recommended_action", "Proxy")

    print(f"=== Deep macOS App & Process Analyzer: '{raw_query}' ===")
    if search_term != q_clean:
        print(f"Resolved Alias    : '{raw_query}' -> '{search_term}'")

    suggested_tokens: List[str] = []
    shared_warnings: List[str] = []

    # 1. App Bundles (recursive Mach-O scan)
    bundles, related_bundles = find_matching_app_bundles(search_term, extra_paths=extra_paths)
    print(f"\n[1] Installed .app Bundles ({len(bundles)} matched):")
    if bundles:
        for b in bundles:
            binfo = inspect_app_bundle_deep(b)
            print(f"  - {binfo['app_path']}")
            if binfo["bundle_id"]:
                print(f"    Bundle ID : {binfo['bundle_id']}")
            if binfo["binaries"]:
                print(f"    Mach-O Exe: {', '.join(binfo['binaries'])}")
            main_exec = binfo["main_exec"]
            if (
                main_exec
                and main_exec.lower() not in SHARED_RUNTIME_BINARIES
                and main_exec.lower() not in SKIP_HELPER_BINARIES
            ):
                suggested_tokens.append(f"*{main_exec}*")
                suggested_tokens.append(main_exec)
            for bn in binfo["binaries"]:
                if bn.lower() in SHARED_RUNTIME_BINARIES:
                    shared_warnings.append(bn)
                elif bn.lower() not in SKIP_HELPER_BINARIES:
                    suggested_tokens.append(bn)
            if (
                binfo["bundle_id"]
                and binfo["bundle_id"].lower() not in SKIP_HELPER_BINARIES
            ):
                suggested_tokens.append(binfo["bundle_id"])
        if related_bundles:
            rel_names = ", ".join(os.path.basename(rb) for rb in related_bundles)
            print(f"  (Related separate app(s) skipped to avoid over-matching: {rel_names})")
    else:
        print("  (No matching .app bundle found)")

    # 2. CLI Binary in PATH
    cli_path = shutil.which(q_clean) or shutil.which(search_term.lower())
    print("\n[2] CLI Binary in PATH:")
    if cli_path:
        real_cli = os.path.realpath(cli_path)
        cli_name = os.path.basename(cli_path)
        if is_macho_executable(real_cli):
            print(f"  - {cli_path} -> Native Mach-O executable ({os.path.basename(real_cli)})")
            if cli_name.lower() not in SHARED_RUNTIME_BINARIES:
                suggested_tokens.append(cli_name)
                real_base = os.path.basename(real_cli)
                if real_base != cli_name and real_base.lower() not in SHARED_RUNTIME_BINARIES:
                    suggested_tokens.append(real_base)
            else:
                shared_warnings.append(cli_name)
        else:
            shebang_rt = inspect_cli_shebang(real_cli)
            print(f"  - {cli_path} -> Script wrapper (Runtime: {shebang_rt or 'unknown'})")
            if shebang_rt:
                shared_warnings.append(shebang_rt)
    else:
        print("  (No matching CLI executable in PATH)")

    # 3. Running Processes
    print("\n[3] Running Processes:")
    try:
        ps_out = subprocess.check_output(
            ["ps", "-axo", "pid,comm,args"], text=True, stderr=subprocess.DEVNULL
        )
    except Exception:
        ps_out = ""

    kw_low = search_term.lower()
    proc_lines: List[str] = []
    for line in ps_out.splitlines()[1:]:
        if kw_low in line.lower() and "manage_rules.py" not in line:
            proc_lines.append(line.strip())
            parts = line.strip().split(None, 2)
            if len(parts) >= 2:
                comm_base = os.path.basename(parts[1])
                if comm_base.lower() in SHARED_RUNTIME_BINARIES:
                    shared_warnings.append(comm_base)
                elif kw_low in comm_base.lower() and comm_base not in SKIP_HELPER_BINARIES:
                    suggested_tokens.append(comm_base)

    if proc_lines:
        for pl in proc_lines[:15]:
            print(f"  {pl[:120]}")
        if len(proc_lines) > 15:
            print(f"  ... ({len(proc_lines) - 15} more)")
    else:
        print("  (Not currently running)")

    # 4. Active Sockets (including stuck SYN_SENT connections!)
    print("\n[4] Active Network Sockets (lsof):")
    try:
        lsof_out = subprocess.check_output(
            ["lsof", "-i", "-P", "-n"], text=True, stderr=subprocess.DEVNULL
        )
    except Exception:
        lsof_out = ""

    sock_lines = [ln for ln in lsof_out.splitlines() if kw_low in ln.lower()]
    stalled = [ln for ln in sock_lines if "SYN_SENT" in ln]
    if sock_lines:
        for sl in sock_lines[:15]:
            print(f"  {sl}")
        if stalled:
            print(f"  ! Detected {len(stalled)} stalled SYN_SENT connection(s) — confirms proxy/bypass rule needed!")
    else:
        print("  (No active sockets at this instant)")

    # 5. Synthesized Actionable Recommendation
    print("\n[5] Synthesized Ready-to-Apply Rule Command:")
    rule_title = os.path.basename(bundles[0])[:-4] if bundles else search_term
    pos_flag = " --position top" if action_hint == "Direct" else ""

    if preset_hint and preset_hint in PRESETS and action_hint == "Proxy":
        print(f"  Curated Preset Available: `--preset {preset_hint}`")

    if suggested_tokens:
        rec_apps = format_token_list("; ".join(suggested_tokens), quote_spaces=True)
        cmd_str = (
            f"  python3 {os.path.abspath(__file__)} --add "
            f"--name \"{rule_title}\" --apps '{rec_apps}' --action {action_hint}{pos_flag}"
        )
        if targets_hint:
            cmd_str += f" --targets '{targets_hint}'"
        print(cmd_str)
    elif targets_hint:
        print(
            f"  python3 {os.path.abspath(__file__)} --add "
            f"--name \"{rule_title}\" --targets '{targets_hint}' --action {action_hint}"
        )
    else:
        fallback_pat = f"*{search_term}*"
        print(
            f"  python3 {os.path.abspath(__file__)} --add "
            f"--name \"{rule_title}\" --apps '{format_token_list(fallback_pat, True)}' --action {action_hint}{pos_flag}"
        )

    if shared_warnings:
        uniq = ", ".join(sorted(set(shared_warnings)))
        print(
            f"  [Smart Safety Note] Shared runtime ({uniq}) was intentionally excluded from global `--apps` "
            f"so unrelated local scripts stay Direct. Prefer `--targets` domain rules for {uniq}-based CLIs."
        )


# ---------------------------------------------------------------------------
# XML Profile Generation, Hygiene & Formatting
# ---------------------------------------------------------------------------

def format_token_list(raw: str, quote_spaces: bool = False) -> str:
    if not raw:
        return ""
    tokens = [t.strip() for t in raw.replace(";", "\n").splitlines() if t.strip()]
    seen: Set[str] = set()
    cleaned: List[str] = []
    for t in tokens:
        if t.startswith("&quot;") and t.endswith("&quot;"):
            t = t[6:-6].strip()
        elif len(t) >= 2 and t[0] == '"' and t[-1] == '"':
            t = t[1:-1].strip()
        if not t:
            continue
        formatted = f'"{t}"' if (quote_spaces and " " in t) else t
        key = formatted.lower() if not quote_spaces else formatted
        if key not in seen:
            seen.add(key)
            cleaned.append(formatted)
    return "; ".join(cleaned)


def merge_token_lists(existing: str, added: str, quote_spaces: bool = False) -> str:
    combined = f"{existing}; {added}" if existing else added
    return format_token_list(combined, quote_spaces=quote_spaces)


def ensure_subelement(parent: ET.Element, tag: str) -> ET.Element:
    el = parent.find(tag)
    if el is None:
        el = ET.SubElement(parent, tag)
    return el


def set_proxy_in_root(
    root: ET.Element,
    host: str,
    port: int,
    proxy_type: str = "SOCKS5",
    proxy_id: str = "100",
) -> None:
    ptype = proxy_type.upper()
    if ptype == "HTTP":
        ptype = "HTTPS"
    proxy_list = ensure_subelement(root, "ProxyList")
    target_proxy = None
    for p in proxy_list.findall("Proxy"):
        if p.get("id") == str(proxy_id):
            target_proxy = p
            break
    if target_proxy is None:
        target_proxy = ET.SubElement(proxy_list, "Proxy", {"id": str(proxy_id)})
    target_proxy.set("type", ptype)

    addr_el = ensure_subelement(target_proxy, "Address")
    addr_el.text = host
    port_el = ensure_subelement(target_proxy, "Port")
    port_el.text = str(port)
    opt_el = ensure_subelement(target_proxy, "Options")
    if not (opt_el.text and opt_el.text.strip()):
        opt_el.text = "0"


def get_primary_proxy_info(root: ET.Element, proxy_id: str = "100") -> Optional[Dict[str, Any]]:
    proxy_list = root.find("ProxyList")
    if proxy_list is None:
        return None
    proxies = proxy_list.findall("Proxy")
    chosen = None
    for p in proxies:
        if p.get("id") == str(proxy_id):
            chosen = p
            break
    if chosen is None and proxies:
        chosen = proxies[0]
    if chosen is None:
        return None
    try:
        port_val = int(chosen.findtext("Port", "0").strip())
    except ValueError:
        port_val = 0
    return {
        "id": chosen.get("id", "100"),
        "type": chosen.get("type", "SOCKS5"),
        "host": chosen.findtext("Address", "127.0.0.1").strip(),
        "port": port_val,
    }


def make_rule_element(
    name: str,
    action: str = "Direct",
    apps: Optional[str] = None,
    targets: Optional[str] = None,
    ports: Optional[str] = None,
    proxy_id: str = "100",
    enabled: bool = True,
) -> ET.Element:
    rule = ET.Element("Rule", {"enabled": "true" if enabled else "false"})
    name_el = ET.SubElement(rule, "Name")
    name_el.text = name
    if apps:
        app_el = ET.SubElement(rule, "Applications")
        app_el.text = format_token_list(apps, quote_spaces=True)
    if targets:
        tgt_el = ET.SubElement(rule, "Targets")
        tgt_el.text = format_token_list(targets, quote_spaces=False)
    if ports:
        prt_el = ET.SubElement(rule, "Ports")
        prt_el.text = format_token_list(ports, quote_spaces=False)
    act_el = ET.SubElement(rule, "Action", {"type": action})
    if action == "Proxy":
        act_el.text = str(proxy_id)
    return rule


def build_clean_profile_root(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 7890,
    proxy_type: str = "SOCKS5",
    proxy_id: str = "100",
) -> ET.Element:
    root = ET.Element(
        "ProxifierProfile",
        {
            "version": "101",
            "platform": "MacOSX",
            "product_id": "2",
            "product_minver": "200",
        },
    )
    ensure_profile_structure(
        root,
        default_proxy={
            "id": str(proxy_id),
            "host": proxy_host,
            "port": int(proxy_port),
            "type": proxy_type.upper(),
        },
    )
    return root


def ensure_profile_structure(
    root: ET.Element, default_proxy: Optional[Dict[str, Any]] = None
) -> None:
    root.set("version", root.get("version", "101"))
    root.set("platform", "MacOSX")
    root.set("product_id", root.get("product_id", "2"))
    root.set("product_minver", root.get("product_minver", "200"))

    options = ensure_subelement(root, "Options")
    resolve = ensure_subelement(options, "Resolve")

    auto_mode = ensure_subelement(resolve, "AutoModeDetection")
    auto_mode.set("enabled", "false")

    via_proxy = ensure_subelement(resolve, "ViaProxy")
    via_proxy.set("enabled", "true")
    try_local = ensure_subelement(via_proxy, "TryLocalDnsFirst")
    try_local.set("enabled", "false")

    excl = ensure_subelement(resolve, "ExclusionList")
    excl.set("ExcludeSimpleHostnames", "true")
    excl.set("ExcludeLocalhost", "true")
    excl.set("ExcludeSelfHostname", "true")
    excl.set("ExcludeLocalDomain", "true")
    if not (excl.text and excl.text.strip()):
        excl.text = "localhost;%SimpleHostnames%;%ComputerName%;*.local;"

    enc = ensure_subelement(options, "Encryption")
    if not enc.get("mode"):
        enc.set("mode", "basic")

    defaults_bool = [
        ("HttpProxiesSupport", "false"),
        ("HandleDirectConnections", "false"),
        ("ConnectionLoopDetection", "true"),
        ("ProcessServices", "true"),
        ("ProcessOtherUsers", "true"),
        ("BlockUDP443", "false"),
    ]
    for tag_name, val in defaults_bool:
        el = ensure_subelement(options, tag_name)
        el.attrib.pop("mode", None)
        el.set("enabled", val)

    proxy_list = ensure_subelement(root, "ProxyList")
    if len(proxy_list.findall("Proxy")) == 0:
        if default_proxy is None:
            detected = probe_local_proxies()
            if detected:
                top = detected[0]
                default_proxy = {
                    "id": "100",
                    "host": top["host"],
                    "port": top["port"],
                    "type": top["type"],
                }
            else:
                default_proxy = {
                    "id": "100",
                    "host": "127.0.0.1",
                    "port": 7890,
                    "type": "SOCKS5",
                }
        set_proxy_in_root(
            root,
            host=default_proxy["host"],
            port=int(default_proxy["port"]),
            proxy_type=default_proxy["type"],
            proxy_id=str(default_proxy.get("id", "100")),
        )

    ensure_subelement(root, "ChainList")
    rule_list = ensure_subelement(root, "RuleList")

    custom_rules: List[ET.Element] = []
    localhost_rule: Optional[ET.Element] = None
    bypass_rule: Optional[ET.Element] = None
    default_rule: Optional[ET.Element] = None

    for r in list(rule_list.findall("Rule")):
        rname = (r.findtext("Name") or "").strip()
        if rname == "Localhost":
            localhost_rule = r
        elif rname == PROXY_CORE_BYPASS_NAME:
            bypass_rule = r
        elif rname == "Default":
            default_rule = r
        else:
            custom_rules.append(r)

    if localhost_rule is None:
        localhost_rule = make_rule_element(
            "Localhost", action="Direct", targets=LOCALHOST_TARGETS, enabled=True
        )
    else:
        localhost_rule.set("enabled", "true")
        t_el = ensure_subelement(localhost_rule, "Targets")
        t_el.text = LOCALHOST_TARGETS
        a_el = ensure_subelement(localhost_rule, "Action")
        a_el.set("type", "Direct")
        a_el.text = None

    if bypass_rule is None:
        bypass_rule = make_rule_element(
            PROXY_CORE_BYPASS_NAME,
            action="Direct",
            apps=PROXY_CORE_BYPASS_APPS,
            enabled=True,
        )
    else:
        bypass_rule.set("enabled", "true")
        apps_el = ensure_subelement(bypass_rule, "Applications")
        apps_el.text = merge_token_lists(
            apps_el.text or "", PROXY_CORE_BYPASS_APPS, quote_spaces=True
        )
        a_el = ensure_subelement(bypass_rule, "Action")
        a_el.set("type", "Direct")
        a_el.text = None

    if default_rule is None:
        default_rule = make_rule_element("Default", action="Direct", enabled=True)
    else:
        default_rule.set("enabled", "true")

    rule_list.clear()
    rule_list.append(localhost_rule)
    rule_list.append(bypass_rule)
    for cr in custom_rules:
        rule_list.append(cr)
    rule_list.append(default_rule)


def strip_container_whitespace(elem: ET.Element) -> None:
    if len(elem) > 0:
        if elem.text is not None and not elem.text.strip():
            elem.text = None
        for child in elem:
            strip_container_whitespace(child)
    if elem.tail is not None and not elem.tail.strip():
        elem.tail = None


def serialize_profile(root: ET.Element) -> str:
    strip_container_whitespace(root)
    ET.indent(root, space="    ")
    body = ET.tostring(root, encoding="unicode")
    body = re.sub(
        r"<Applications>(.*?)</Applications>",
        lambda m: "<Applications>" + m.group(1).replace('"', "&quot;") + "</Applications>",
        body,
        flags=re.DOTALL,
    )
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + body + "\n"


def cleanup_stray_profiles() -> List[str]:
    removed: List[str] = []
    for folder in (SANDBOX_PROFILES_DIR, APP_SUPPORT_PROFILES_DIR):
        if not os.path.isdir(folder):
            continue
        for fname in os.listdir(folder):
            if fname.lower().endswith(".ppx") and fname != "Proxifier.ppx":
                fpath = os.path.join(folder, fname)
                try:
                    os.remove(fpath)
                    removed.append(fpath)
                except OSError:
                    pass
    return removed


def save_master_profile(root: ET.Element) -> None:
    ensure_profile_structure(root)
    xml_text = serialize_profile(root)

    for target in (SANDBOX_MASTER, APP_SUPPORT_MASTER):
        os.makedirs(os.path.dirname(target), exist_ok=True)
        tmp_path = target + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(xml_text)
        os.replace(tmp_path, target)

    cleanup_stray_profiles()


def load_or_bootstrap_profile(auto_bootstrap: bool = True) -> Tuple[ET.Element, bool]:
    for candidate in (SANDBOX_MASTER, APP_SUPPORT_MASTER):
        if os.path.exists(candidate):
            tree = ET.parse(candidate)
            root = tree.getroot()
            ensure_profile_structure(root)
            return root, False

    if not auto_bootstrap:
        raise FileNotFoundError(SANDBOX_MASTER)

    detected = probe_local_proxies()
    if detected:
        top = detected[0]
        print(
            f"[Auto-Bootstrap] Bound Proxy [100] to active {top['process']}: "
            f"{top['host']}:{top['port']} ({top['type']})"
        )
        root = build_clean_profile_root(
            proxy_host=top["host"],
            proxy_port=top["port"],
            proxy_type=top["type"],
            proxy_id="100",
        )
    else:
        print(
            "[Auto-Bootstrap] No live local proxy listener detected yet; "
            "initializing master template (run `--check-lan` to inspect your proxy app)."
        )
        root = build_clean_profile_root()

    return root, True


# ---------------------------------------------------------------------------
# Sandbox Preferences & Zero-Popup Hot Reload
# ---------------------------------------------------------------------------

def get_active_profile_pref() -> str:
    res = subprocess.run(
        ["defaults", "read", PREF_DOMAIN, "SettingsActiveProfile"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return res.stdout.strip()
    return ""


def set_active_profile_pref(profile_name: str = "Proxifier") -> None:
    subprocess.run(
        ["defaults", "write", PREF_DOMAIN, "SettingsActiveProfile", "-string", profile_name],
        check=False,
        capture_output=True,
    )


def is_proxifier_running() -> bool:
    res = subprocess.run(["pgrep", "-x", "Proxifier"], capture_output=True, text=True)
    return res.returncode == 0


def is_sysext_running() -> bool:
    res = subprocess.run(
        ["pgrep", "-f", "com.initex.proxifier.v3.macos.ProxifierExtension"],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def applescript_reload_proxifier() -> Tuple[bool, str]:
    osa = """
tell application "System Events"
    if not (exists process "Proxifier") then
        return "NOT_RUNNING"
    end if
    tell process "Proxifier"
        tell menu bar 1
            tell menu bar item "File"
                tell menu "File"
                    tell menu item "Load Profile"
                        tell menu "Load Profile"
                            if exists menu item "Proxifier" then
                                click menu item "Proxifier"
                                return "OK"
                            else
                                return "MENU_ITEM_MISSING"
                            end if
                        end tell
                    end tell
                end tell
            end tell
        end tell
    end tell
end tell
"""
    res = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True)
    out = res.stdout.strip()
    if res.returncode == 0 and out == "OK":
        return True, "Reloaded silently via File -> Load Profile -> Proxifier"
    err_detail = out or res.stderr.strip() or f"rc={res.returncode}"
    return False, err_detail


def clean_restart_with_master_profile() -> str:
    if not os.path.exists(PROXIFIER_APP):
        set_active_profile_pref("Proxifier")
        return "Master profile saved (/Applications/Proxifier.app not installed yet; install via `brew install --cask proxifier`)."

    if is_proxifier_running():
        subprocess.run(["killall", "Proxifier"], capture_output=True)
        for _ in range(20):
            if not is_proxifier_running():
                break
            time.sleep(0.1)

    cleanup_stray_profiles()
    set_active_profile_pref("Proxifier")

    subprocess.run(["open", "-g", "-a", "Proxifier"], check=False)
    for _ in range(25):
        if is_proxifier_running():
            break
        time.sleep(0.1)
    time.sleep(0.6)
    return "Proxifier transitioned cleanly to 'Proxifier' master profile (zero modal prompts)."


def reload_proxifier(force_clean_restart: bool = False) -> None:
    if not os.path.exists(PROXIFIER_APP):
        print(
            "Profile saved. (/Applications/Proxifier.app is not installed yet — "
            "install via `brew install --cask proxifier`.)"
        )
        return

    active_pref = get_active_profile_pref()
    need_bootstrap_transition = (
        force_clean_restart
        or active_pref != "Proxifier"
        or not is_proxifier_running()
    )

    if need_bootstrap_transition:
        print(clean_restart_with_master_profile())
        return

    ok, detail = applescript_reload_proxifier()
    if ok:
        print(detail)
    else:
        msg = clean_restart_with_master_profile()
        print(f"{msg} (Fallback from menu reload: {detail})")


# ---------------------------------------------------------------------------
# Rule CRUD Operations
# ---------------------------------------------------------------------------

def add_or_update_rule(
    root: ET.Element,
    name: str,
    apps: Optional[str] = None,
    targets: Optional[str] = None,
    ports: Optional[str] = None,
    action: str = "Proxy",
    proxy_id: str = "100",
    merge: bool = False,
    position: str = "before-default",
) -> str:
    ensure_profile_structure(root)
    rule_list = root.find("RuleList")
    assert rule_list is not None

    existing = None
    for r in rule_list.findall("Rule"):
        if (r.findtext("Name") or "").strip().lower() == name.strip().lower():
            existing = r
            break

    if existing is not None:
        rule = existing
        rule.set("enabled", "true")
        name_el = ensure_subelement(rule, "Name")
        name_el.text = name.strip()
        status = f"Updated rule '{name.strip()}'"
    else:
        rule = ET.Element("Rule", {"enabled": "true"})
        name_el = ET.SubElement(rule, "Name")
        name_el.text = name.strip()

        rules = list(rule_list.findall("Rule"))
        if position == "top":
            insert_idx = min(2, len(rules))
        else:
            insert_idx = max(len(rules) - 1, 0)
            for idx, r in enumerate(rules):
                if (r.findtext("Name") or "").strip() == "Default":
                    insert_idx = idx
                    break
        rule_list.insert(insert_idx, rule)
        status = f"Added rule '{name.strip()}'"

    if apps is not None:
        if apps.strip() == "":
            el = rule.find("Applications")
            if el is not None:
                rule.remove(el)
        else:
            el = ensure_subelement(rule, "Applications")
            if merge and el.text:
                el.text = merge_token_lists(el.text, apps, quote_spaces=True)
            else:
                el.text = format_token_list(apps, quote_spaces=True)

    if targets is not None:
        if targets.strip() == "":
            el = rule.find("Targets")
            if el is not None:
                rule.remove(el)
        else:
            el = ensure_subelement(rule, "Targets")
            if merge and el.text:
                el.text = merge_token_lists(el.text, targets, quote_spaces=False)
            else:
                el.text = format_token_list(targets, quote_spaces=False)

    if ports is not None:
        if ports.strip() == "":
            el = rule.find("Ports")
            if el is not None:
                rule.remove(el)
        else:
            el = ensure_subelement(rule, "Ports")
            if merge and el.text:
                el.text = merge_token_lists(el.text, ports, quote_spaces=False)
            else:
                el.text = format_token_list(ports, quote_spaces=False)

    act_el = ensure_subelement(rule, "Action")
    act_el.set("type", action)
    act_el.text = str(proxy_id) if action == "Proxy" else None

    return status


def set_rule_enabled(root: ET.Element, name: str, enabled: bool) -> bool:
    rule_list = root.find("RuleList")
    if rule_list is None:
        return False
    for r in rule_list.findall("Rule"):
        rname = (r.findtext("Name") or "").strip()
        if rname.lower() == name.strip().lower():
            if not enabled and rname in PROTECTED_RULES:
                print(f"Error: Guard rule '{rname}' cannot be disabled.", file=sys.stderr)
                sys.exit(1)
            r.set("enabled", "true" if enabled else "false")
            print(f"{'Enabled' if enabled else 'Disabled'} rule: {rname}")
            return True
    print(f"Rule '{name}' not found.", file=sys.stderr)
    return False


def remove_rule(root: ET.Element, name: str, force: bool = False) -> bool:
    rule_list = root.find("RuleList")
    if rule_list is None:
        return False
    for r in list(rule_list.findall("Rule")):
        rname = (r.findtext("Name") or "").strip()
        if rname.lower() == name.strip().lower():
            if rname in PROTECTED_RULES and not force:
                print(
                    f"Error: Protected guard rule '{rname}' cannot be removed (use --force to override).",
                    file=sys.stderr,
                )
                sys.exit(1)
            rule_list.remove(r)
            print(f"Removed rule: {rname}")
            return True
    print(f"Rule '{name}' not found.", file=sys.stderr)
    return False


def apply_presets_to_root(root: ET.Element, spec_str: str, proxy_id: str) -> None:
    raw = spec_str.strip().lower()
    if raw == "core":
        keys = list(CORE_PRESET_KEYS)
    elif raw == "all":
        keys = list(PRESETS.keys())
    else:
        keys = [k.strip().lower() for k in spec_str.split(",") if k.strip()]

    for k in keys:
        if k not in PRESETS:
            valid = ", ".join(PRESETS.keys())
            print(f"Error: Unknown preset '{k}'. Valid presets: {valid}", file=sys.stderr)
            sys.exit(1)
        p = PRESETS[k]
        msg = add_or_update_rule(
            root,
            name=p["name"],
            apps=p.get("apps"),
            targets=p.get("targets"),
            action=p.get("action", "Proxy"),
            proxy_id=proxy_id,
        )
        print(f"[Preset:{k}] {msg}")


def print_profile_summary(root: ET.Element) -> None:
    pinfo = get_primary_proxy_info(root)
    active_pref = get_active_profile_pref() or "<unset>"
    via_el = root.find("./Options/Resolve/ViaProxy")
    dns_mode = (
        "Remote via Proxy"
        if (via_el is not None and via_el.get("enabled") == "true")
        else "Local/Auto"
    )

    if pinfo:
        p_host, p_port, p_type = pinfo["host"], pinfo["port"], pinfo["type"]
        reachable = (
            test_socks5(p_host, p_port, 0.8)
            if p_type.upper() == "SOCKS5"
            else test_http_proxy(p_host, p_port, 0.8)
        )
        state_str = "ONLINE" if reachable else "OFFLINE"
        print(
            f"Proxy [{pinfo['id']}]: {p_host}:{p_port} ({p_type}) [{state_str}]  |  "
            f"DNS: {dns_mode}  |  ActiveProfile: {active_pref}"
        )
    else:
        print(f"Proxy: <None>  |  DNS: {dns_mode}  |  ActiveProfile: {active_pref}")

    print("=" * 94)
    print(f"{'#':<3} {'On':<4} {'Rule Name':<28} {'Action':<14} {'Criteria'}")
    print("-" * 94)

    rule_list = root.find("RuleList")
    if rule_list is None:
        return
    for idx, rule in enumerate(rule_list.findall("Rule"), 1):
        enabled = "✓" if rule.get("enabled", "true") == "true" else "✗"
        name = rule.findtext("Name", default="<Unnamed>")
        act_el = rule.find("Action")
        action = act_el.get("type", "Unknown") if act_el is not None else "Unknown"
        if action == "Proxy" and act_el is not None and act_el.text:
            action = f"Proxy ({act_el.text.strip()})"

        parts = []
        apps = rule.findtext("Applications", default="").strip()
        targets = rule.findtext("Targets", default="").strip()
        ports = rule.findtext("Ports", default="").strip()
        if apps:
            parts.append(f"Apps: {apps}")
        if targets:
            parts.append(f"Targets: {targets}")
        if ports:
            parts.append(f"Ports: {ports}")
        criteria = " | ".join(parts) if parts else "Any"
        print(f"{idx:<3} {enabled:<4} {name:<28} {action:<14} {criteria}")


# ---------------------------------------------------------------------------
# Health Check & Auto-Doctor
# ---------------------------------------------------------------------------

def run_doctor(auto_fix: bool = False) -> int:
    print("=== Proxifier Unified Architecture Health Check (--doctor) ===")
    issues = 0

    app_ok = os.path.isdir(PROXIFIER_APP)
    proc_ok = is_proxifier_running()
    ext_ok = is_sysext_running()
    print(
        f"[1] App & System Extension : App={'OK' if app_ok else 'MISSING'} | "
        f"Process={'RUNNING' if proc_ok else 'STOPPED'} | "
        f"SystemExtension={'ACTIVE' if ext_ok else 'INACTIVE'}"
    )
    if not app_ok:
        print("    ! Install Proxifier via: `brew install --cask proxifier`")
        issues += 1
    elif not ext_ok:
        print(
            "    ! Allow Proxifier Network Filter/System Extension in: "
            "System Settings -> General -> Login Items & Extensions"
        )
        issues += 1

    master_ok = os.path.isfile(SANDBOX_MASTER)
    mirror_ok = os.path.isfile(APP_SUPPORT_MASTER)
    stray_files: List[str] = []
    for folder in (
        SANDBOX_PROFILES_DIR,
        APP_SUPPORT_PROFILES_DIR,
        os.path.expanduser("~/Desktop"),
        os.path.expanduser("~/Downloads"),
    ):
        if os.path.isdir(folder):
            for fn in os.listdir(folder):
                if fn.lower().endswith(".ppx"):
                    full_p = os.path.join(folder, fn)
                    if full_p not in (SANDBOX_MASTER, APP_SUPPORT_MASTER):
                        stray_files.append(full_p)

    if auto_fix and (not master_ok or not mirror_ok or stray_files):
        root, _ = load_or_bootstrap_profile(auto_bootstrap=True)
        save_master_profile(root)
        stray_files = [
            sf
            for sf in stray_files
            if not (
                sf.startswith(SANDBOX_PROFILES_DIR)
                or sf.startswith(APP_SUPPORT_PROFILES_DIR)
            )
        ]
        master_ok = os.path.isfile(SANDBOX_MASTER)
        mirror_ok = os.path.isfile(APP_SUPPORT_MASTER)

    print(
        f"[2] Single Source of Truth : SandboxMaster={'OK' if master_ok else 'MISSING'} | "
        f"Mirror={'OK' if mirror_ok else 'MISSING'} | "
        f"StrayPPX={len(stray_files)}"
    )
    if not master_ok or not mirror_ok:
        issues += 1
    if stray_files:
        issues += 1
        for sf in stray_files:
            print(f"    ! Stray .ppx detected: {sf}")

    active_pref = get_active_profile_pref()
    pref_ok = active_pref == "Proxifier"
    if not pref_ok and auto_fix and master_ok:
        clean_restart_with_master_profile()
        active_pref = get_active_profile_pref()
        pref_ok = active_pref == "Proxifier"
    print(
        f"[3] Zero-Popup Preference  : SettingsActiveProfile='{active_pref}' "
        f"({'OK' if pref_ok else 'NEEDS_INIT'})"
    )
    if not pref_ok:
        issues += 1

    if not master_ok:
        print("\nResult: UNINITIALIZED. Run `--init` or `--doctor --fix` to bootstrap.")
        return 1

    root = ET.parse(SANDBOX_MASTER).getroot()

    via_el = root.find("./Options/Resolve/ViaProxy")
    auto_el = root.find("./Options/Resolve/AutoModeDetection")
    loop_el = root.find("./Options/ConnectionLoopDetection")
    dns_ok = (
        via_el is not None
        and via_el.get("enabled") == "true"
        and auto_el is not None
        and auto_el.get("enabled") == "false"
    )
    loop_ok = loop_el is not None and loop_el.get("enabled") == "true"

    rules = root.findall("./RuleList/Rule")
    rule_names = [(r.findtext("Name") or "").strip() for r in rules]
    guards_ok = (
        len(rule_names) >= 3
        and rule_names[0] == "Localhost"
        and rule_names[1] == PROXY_CORE_BYPASS_NAME
        and rule_names[-1] == "Default"
    )
    if (not dns_ok or not loop_ok or not guards_ok) and auto_fix:
        save_master_profile(root)
        reload_proxifier()
        dns_ok = loop_ok = guards_ok = True

    print(
        f"[4] DNS & Anti-Loop Guards : RemoteDNS={'OK' if dns_ok else 'BAD'} | "
        f"LoopDetect={'OK' if loop_ok else 'BAD'} | "
        f"GuardRules={'OK' if guards_ok else 'MISORDERED'}"
    )
    if not (dns_ok and loop_ok and guards_ok):
        issues += 1

    pinfo = get_primary_proxy_info(root)
    detected = probe_local_proxies()
    if pinfo is None:
        print("[5] Upstream Proxy Socket  : MISSING ProxyList entry")
        return 1

    p_host, p_port, p_type = pinfo["host"], pinfo["port"], pinfo["type"]
    handshake_ok = (
        test_socks5(p_host, p_port)
        if p_type.upper() == "SOCKS5"
        else test_http_proxy(p_host, p_port)
    )

    if not handshake_ok and detected and auto_fix:
        best = detected[0]
        print(
            f"    -> Auto-switching offline proxy {p_host}:{p_port} -> "
            f"{best['host']}:{best['port']} ({best['type']}, {best['process']})"
        )
        set_proxy_in_root(root, best["host"], best["port"], best["type"], pinfo["id"])
        save_master_profile(root)
        reload_proxifier()
        p_host, p_port, p_type = best["host"], best["port"], best["type"]
        handshake_ok = True

    lan_flag = ""
    for d in detected:
        if d["port"] == p_port:
            lan_flag = " | LAN=ON" if d["lan_enabled"] else " | LAN=OFF (127.0.0.1 only)"
            break

    print(
        f"[5] Upstream Proxy Socket  : {p_host}:{p_port} ({p_type}) -> "
        f"{'ONLINE' if handshake_ok else 'OFFLINE'}{lan_flag}"
    )
    if not handshake_ok:
        issues += 1
        if detected:
            alt = ", ".join(
                f"{d['host']}:{d['port']} ({d['type']} - {d['process']})"
                for d in detected
            )
            print(f"    ! Active local proxy found on different port: {alt}")
            print("    ! Run `--set-proxy --auto` or `--doctor --fix` to sync.")
        else:
            print("    ! Run `--check-lan` to inspect installed proxy apps & open local/LAN port.")

    if handshake_ok:
        e2e_ok, e2e_msg = test_e2e_via_proxy(p_host, p_port, p_type)
        print(
            f"[6] End-to-End Tunnel Test : {'PASS' if e2e_ok else 'WARN'} ({e2e_msg})"
        )
        if not e2e_ok:
            issues += 1
    else:
        print("[6] End-to-End Tunnel Test : SKIPPED (upstream proxy offline)")

    print("-" * 68)
    if issues == 0:
        print("Result: HEALTHY (All 6 checks passed)")
        return 0
    print(f"Result: {issues} issue(s) found.")
    return 1


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Universal macOS Proxifier Smart Rule & Upstream Proxy Manager"
    )

    mode = parser.add_argument_group("Operations")
    mode.add_argument("--init", action="store_true", help="Initialize or repair master Proxifier.ppx & zero-popup state")
    mode.add_argument("--list", action="store_true", help="List proxy status and all routing rules")
    mode.add_argument("--probe-proxy", action="store_true", help="Auto-detect local proxy clients & handshake-verify ports")
    mode.add_argument("--check-lan", action="store_true", help="Inspect installed proxy clients, LAN sharing status & step-by-step LAN guide")
    mode.add_argument("--enable-lan", action="store_true", help="Attempt automatic Allow-LAN activation (Clash/Mihomo API) or show exact guide")
    mode.add_argument("--scan-mac", action="store_true", help="Scan this Mac for installed apps & CLI tools that commonly need proxy rules")
    mode.add_argument("--set-proxy", action="store_true", help="Update upstream proxy server in ProxyList")
    mode.add_argument("--detect", type=str, metavar="QUERY", help="Deeply analyze an app/CLI/alias (Mach-O helpers, Bundle ID, PATH, sockets)")
    mode.add_argument("--add", action="store_true", help="Add or update a routing rule")
    mode.add_argument("--preset", type=str, metavar="KEYS", help="Apply curated presets ('list', 'core', 'all', or comma-separated keys)")
    mode.add_argument("--enable", type=str, metavar="RULE_NAME", help="Enable a rule by name")
    mode.add_argument("--disable", type=str, metavar="RULE_NAME", help="Disable a rule by name")
    mode.add_argument("--remove", type=str, metavar="RULE_NAME", help="Remove a rule by name")
    mode.add_argument("--reload", action="store_true", help="Silently reload Proxifier.ppx without modal prompts")
    mode.add_argument("--doctor", action="store_true", help="Run 6-point architecture & connectivity diagnostics")

    opts = parser.add_argument_group("Options")
    opts.add_argument("--name", type=str, help="Rule display name (for --add)")
    opts.add_argument("--apps", type=str, help="Applications semicolon list (for --add)")
    opts.add_argument("--targets", type=str, help="Target hosts/IPs semicolon list (for --add)")
    opts.add_argument("--ports", type=str, help="Target ports semicolon list (for --add)")
    opts.add_argument("--action", type=str, default="Proxy", choices=["Proxy", "Direct", "Block"], help="Rule action (default: Proxy)")
    opts.add_argument("--proxy-id", type=str, default="100", help="Proxy ID (default: 100)")
    opts.add_argument("--merge", action="store_true", help="Merge --apps/--targets into existing rule instead of replacing")
    opts.add_argument("--position", type=str, default="before-default", choices=["before-default", "top"], help="Where to insert new rules")
    opts.add_argument("--with-presets", type=str, metavar="KEYS", help="Optional presets to include during --init")

    opts.add_argument("--auto", action="store_true", help="Auto-detect local proxy port/protocol (for --set-proxy)")
    opts.add_argument("--proxy-host", type=str, default="127.0.0.1", help="Upstream proxy host (default: 127.0.0.1)")
    opts.add_argument("--proxy-port", type=int, help="Upstream proxy port (e.g. 1082, 7897, 7890)")
    opts.add_argument("--proxy-type", type=str, choices=["SOCKS5", "HTTPS", "HTTP"], help="Upstream proxy protocol")
    opts.add_argument("--open-proxy-app", action="store_true", help="Bring installed proxy client window to front (with --check-lan/--enable-lan)")
    opts.add_argument("--fix", action="store_true", help="Auto-heal issues found during --doctor")
    opts.add_argument("--force", action="store_true", help="Bypass safety checks")
    opts.add_argument("--json", action="store_true", help="Output JSON (for --probe-proxy)")

    args = parser.parse_args()

    if args.check_lan or args.enable_lan:
        run_check_or_enable_lan(enable_lan=args.enable_lan, open_app=args.open_proxy_app)
        return

    if args.scan_mac:
        run_scan_mac()
        return

    if args.probe_proxy:
        found = probe_local_proxies()
        if args.json:
            print(json.dumps(found, ensure_ascii=False, indent=2))
            return
        if not found:
            print(
                "No active local SOCKS5/HTTP proxy listeners detected on 127.0.0.1.\n"
                "Run `--check-lan` to see installed proxy clients and how to open their local/LAN port."
            )
            sys.exit(1)
        print("Detected Local Proxy Listeners (Handshake Verified):")
        for idx, item in enumerate(found, 1):
            protos = "/".join(item["protocols"])
            lan_tag = f" | LAN: {item['lan_endpoint']}" if item["lan_enabled"] else " | LAN: OFF"
            star = " [RECOMMENDED]" if idx == 1 else ""
            print(
                f"  {idx}. {item['host']}:{item['port']}  ({protos} -> use {item['type']})  "
                f"Client: {item['process']} (PID {item['pid']}){lan_tag}{star}"
            )
        return

    if args.detect:
        detect_app_processes(args.detect)
        return

    if args.preset and args.preset.strip().lower() == "list":
        print("Available Curated Presets:")
        for key, spec in PRESETS.items():
            tag = " [in 'core']" if key in CORE_PRESET_KEYS else ""
            print(f"  - {key:<12} -> {spec['name']:<26} ({spec['desc']}){tag}")
        return

    if args.doctor:
        rc = run_doctor(auto_fix=args.fix)
        sys.exit(rc)

    if args.init:
        if os.path.exists(SANDBOX_MASTER):
            root, _ = load_or_bootstrap_profile(auto_bootstrap=True)
        else:
            root = build_clean_profile_root()

        if args.proxy_port:
            ptype = args.proxy_type or (
                "SOCKS5" if test_socks5(args.proxy_host, args.proxy_port) else "HTTPS"
            )
            set_proxy_in_root(root, args.proxy_host, args.proxy_port, ptype, args.proxy_id)
            print(f"Configured proxy [{args.proxy_id}]: {args.proxy_host}:{args.proxy_port} ({ptype})")
        else:
            detected = probe_local_proxies()
            if detected:
                best = detected[0]
                set_proxy_in_root(root, best["host"], best["port"], best["type"], args.proxy_id)
                print(
                    f"Auto-configured proxy [{args.proxy_id}] from {best['process']}: "
                    f"{best['host']}:{best['port']} ({best['type']})"
                )

        if args.with_presets:
            apply_presets_to_root(root, args.with_presets, args.proxy_id)

        save_master_profile(root)
        reload_proxifier(force_clean_restart=(get_active_profile_pref() != "Proxifier"))
        print_profile_summary(root)
        return

    any_mutating = any([
        args.set_proxy,
        args.add,
        bool(args.preset),
        bool(args.enable),
        bool(args.disable),
        bool(args.remove),
    ])

    if args.list or (not any_mutating and not args.reload):
        if not os.path.exists(SANDBOX_MASTER) and not os.path.exists(APP_SUPPORT_MASTER):
            print(
                "Notice: Master profile 'Proxifier.ppx' is not initialized yet.\n"
                "Run `--init` (or `--add` / `--preset`) to bootstrap automatically."
            )
            detected = probe_local_proxies()
            if detected:
                b = detected[0]
                print(
                    f"Ready local proxy: {b['process']} -> {b['host']}:{b['port']} ({b['type']})"
                )
            else:
                print("Tip: Run `--check-lan` to inspect your installed proxy software.")
            return
        root, _ = load_or_bootstrap_profile(auto_bootstrap=False)
        print_profile_summary(root)
        return

    root, was_bootstrapped = load_or_bootstrap_profile(auto_bootstrap=True)
    modified = was_bootstrapped

    if args.set_proxy:
        if args.auto or not args.proxy_port:
            detected = probe_local_proxies()
            if not detected:
                print(
                    "Error: No active local proxy detected. Run `--check-lan` first or pass `--proxy-port`.",
                    file=sys.stderr,
                )
                sys.exit(1)
            best = detected[0]
            p_host, p_port, p_type = best["host"], best["port"], (args.proxy_type or best["type"])
            print(f"Auto-selected {best['process']}: {p_host}:{p_port} ({p_type})")
        else:
            p_host = args.proxy_host
            p_port = args.proxy_port
            p_type = args.proxy_type or (
                "SOCKS5" if test_socks5(p_host, p_port) else "HTTPS"
            )

        if not args.force:
            ok = (
                test_socks5(p_host, p_port)
                if p_type.upper() == "SOCKS5"
                else test_http_proxy(p_host, p_port)
            )
            if not ok:
                print(
                    f"Error: {p_host}:{p_port} did not pass {p_type} handshake "
                    f"(run `--check-lan` or pass `--force`).",
                    file=sys.stderr,
                )
                sys.exit(1)

        set_proxy_in_root(root, p_host, p_port, p_type, args.proxy_id)
        print(f"Updated Proxy [{args.proxy_id}] -> {p_host}:{p_port} ({p_type})")
        modified = True

    if args.preset:
        apply_presets_to_root(root, args.preset, args.proxy_id)
        modified = True

    if args.add:
        if not args.name:
            print("Error: --name is required with --add.", file=sys.stderr)
            sys.exit(1)
        if not args.apps and not args.targets and not args.ports:
            print(
                "Error: Specify at least one of --apps, --targets, or --ports with --add.",
                file=sys.stderr,
            )
            sys.exit(1)
        msg = add_or_update_rule(
            root,
            name=args.name,
            apps=args.apps,
            targets=args.targets,
            ports=args.ports,
            action=args.action,
            proxy_id=args.proxy_id,
            merge=args.merge,
            position=args.position,
        )
        print(msg)
        modified = True

    if args.enable:
        if set_rule_enabled(root, args.enable, True):
            modified = True

    if args.disable:
        if set_rule_enabled(root, args.disable, False):
            modified = True

    if args.remove:
        if remove_rule(root, args.remove, force=args.force):
            modified = True

    if modified:
        save_master_profile(root)
        reload_proxifier(
            force_clean_restart=(was_bootstrapped or get_active_profile_pref() != "Proxifier")
        )
    elif args.reload:
        reload_proxifier()


if __name__ == "__main__":
    main()
