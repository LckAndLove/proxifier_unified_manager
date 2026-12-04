#!/usr/bin/env python3
"""Stage, but never activate or overwrite, a Windows Proxifier v4 profile."""

import argparse
import ipaddress
import re
from pathlib import Path
import xml.etree.ElementTree as ET

GOOGLE = """
antigravity.google google.com google.com.hk google.com.tw google.co.jp google.co.uk
google.com.sg google.com.au google.ca google.de google.fr google.co.in google.co.kr
googleapis.com googleusercontent.com gstatic.com ggpht.com gmail.com googlemail.com
goo.gl g.co g.page google.app google.dev google.net googlecloud.com cloud.google
googlecode.com googlesource.com golang.org android.com chrome.com chromium.org
googlevideo.com youtube.com youtu.be youtube-nocookie.com ytimg.com youtubeeducation.com
appspot.com firebaseapp.com firebaseio.com firebase.com web.app run.app
googleweblight.com doubleclick.net googlesyndication.com googleadservices.com
googletagmanager.com google-analytics.com gvt1.com gvt2.com gvt3.com withgoogle.com recaptcha.net
""".split()
OPENAI = "openai.com chatgpt.com oaistatic.com oaiusercontent.com oaistatsig.com cdn.openaimerge.com".split()
GITHUB = "github.com github.dev github.io githubassets.com githubusercontent.com githubcopilot.com ghcr.io githubstatus.com git.io".split()
# GitHub's published, service-specific endpoints on shared providers are exact matches.
GITHUB_EXACT = """
default.exp-tas.com
production-copilot-host.webpubsub.azure.com
production-copilot-host-centralus.webpubsub.azure.com
production-copilot-host-centralus-02.webpubsub.azure.com
production-copilot-host-westus.webpubsub.azure.com
production-copilot-host-westus3.webpubsub.azure.com
production-copilot-host-eastasia.webpubsub.azure.com
production-copilot-host-austriaeast.webpubsub.azure.com
mavenregistryv2prod.blob.core.windows.net
npmregistryv2prod.blob.core.windows.net
nugetregistryv2prod.blob.core.windows.net
rubygemsregistryv2prod.blob.core.windows.net
""".split()
PRESETS = {"google-antigravity": GOOGLE, "openai": OPENAI, "github": GITHUB}
EXACT_PRESETS = {"github": GITHUB_EXACT}
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
APP = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+-]*\.exe", re.I)
CORE_RULE = "Proxifier upstream direct"


def child(parent, tag, text=None, **attrs):
    node = ET.SubElement(parent, tag, attrs)
    node.text = text
    return node


def rule(name, action, *, targets=None, apps=None, proxy=None):
    entry = ET.Element("Rule", enabled="true")
    child(entry, "Name", name)
    if targets:
        child(entry, "Targets", targets)
    if apps:
        child(entry, "Applications", apps)
    child(entry, "Action", proxy, type=action)
    return entry


def fresh_profile():
    root = ET.Element("ProxifierProfile", version="102", platform="Windows",
                      product_id="0", product_minver="400")
    resolve = child(child(root, "Options"), "Resolve")
    child(resolve, "AutoModeDetection", enabled="true")
    child(resolve, "ViaProxy", enabled="false")
    child(root, "ProxyList")
    child(root, "ChainList")
    rules = child(root, "RuleList")
    rules.append(rule("Localhost", "Direct", targets="localhost; 127.0.0.1; ::1; %ComputerName%"))
    rules.append(rule("Default", "Direct"))
    return root


def stage(root, name, domains, host, port, upstream_apps=(), replace=(), *, exact_domains=()):
    if root.tag != "ProxifierProfile" or root.get("platform") != "Windows" or root.get("version") != "102":
        raise ValueError("Expected a Windows Proxifier v4 version 102 profile export.")
    rules, proxies = root.find("RuleList"), root.find("ProxyList")
    if rules is None or proxies is None:
        raise ValueError("The input profile is missing RuleList or ProxyList.")
    defaults = [r for r in rules if r.findtext("Name", "").casefold() == "default"]
    if len(defaults) != 1 or defaults[0].find("Action") is None:
        raise ValueError("Expected exactly one Default rule with an action.")
    protected = {"default", "localhost", CORE_RULE.casefold()}
    if not name.strip() or name.casefold() in protected:
        raise ValueError("Use a non-empty custom proxy rule name.")
    names = {r.findtext("Name", "").casefold() for r in rules}
    requested = {r.casefold() for r in replace}
    if requested & protected or not requested <= names:
        raise ValueError("Replacement names must be existing, non-protected rules.")
    if name.casefold() in names - requested:
        raise ValueError("Rule name already exists; use --replace-rule to replace it.")

    requested_domains = list(dict.fromkeys(d.strip().lower().rstrip(".") for d in domains))
    exact = list(dict.fromkeys(d.strip().lower().rstrip(".") for d in exact_domains))
    all_domains = requested_domains + exact
    if not all_domains or any(not HOST.fullmatch(d) for d in all_domains):
        raise ValueError("Provide DNS suffixes such as example.com, without wildcard or scheme.")
    for app in upstream_apps:
        if not APP.fullmatch(app):
            raise ValueError("Upstream processes must be executable basenames, without paths.")
    if not 1 <= port <= 65535:
        raise ValueError("SOCKS5 port must be 1–65535.")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if host.lower() != "localhost" and not HOST.fullmatch(host.lower()):
            raise ValueError("Upstream host must be an IP address or DNS hostname.") from None

    existing = next((p for p in proxies
                     if p.get("type") == "SOCKS5" and p.findtext("Address") == host
                     and p.findtext("Port") == str(port)
                     and p.find("Authentication") is None and p.get("id")), None)
    if existing is None:
        used = {p.get("id") for p in proxies}
        used.update(c.get("id") for c in root.findall("./ChainList/Chain"))
        i = 100
        while str(i) in used:
            i += 1
        existing = child(proxies, "Proxy", id=str(i), type="SOCKS5")
        child(existing, "Address", host)
        child(existing, "Port", str(port))
        child(existing, "Options", "0")

    for r in list(rules):
        if r.findtext("Name", "").casefold() in requested:
            rules.remove(r)
    if upstream_apps:
        # Install a dedicated bypass before any rules that could route the core.
        bypass = rules.find(f"Rule[Name='{CORE_RULE}']")
        if bypass is None:
            bypass = rule(CORE_RULE, "Direct")
            rules.insert(0, bypass)
        elif (bypass.get("enabled") != "true" or bypass.find("Action") is None
              or bypass.find("Action").get("type") != "Direct"
              or bypass.find("Targets") is not None or bypass.find("Ports") is not None):
            raise ValueError("Existing upstream bypass conflicts with the expected direct-only rule.")
        applications = bypass.find("Applications")
        if applications is None:
            applications = child(bypass, "Applications")
        old = (applications.text or "").split("; ")
        quoted = [f'"{a}"' if " " in a else a for a in upstream_apps]
        applications.text = "; ".join(dict.fromkeys(filter(None, old + quoted)))

    suffix_targets = [v for d in requested_domains for v in (d, "*." + d)]
    targets = "; ".join(dict.fromkeys(suffix_targets + exact))
    rules.insert(list(rules).index(defaults[0]),
                 rule(name, "Proxy", targets=targets, proxy=existing.get("id")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Exported/active PPX; omit only for a fresh profile.")
    parser.add_argument("--output", type=Path, required=True, help="New PPX file; never overwrites.")
    parser.add_argument("--preset", action="append", choices=PRESETS, default=[],
                        help="Repeat to combine presets into one destination rule.")
    parser.add_argument("--domain", action="append", default=[])
    parser.add_argument("--name", default="Google + Antigravity")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--direct-app", action="append", default=[])
    parser.add_argument("--replace-rule", action="append", default=[])
    args = parser.parse_args()
    try:
        if args.output.suffix.lower() != ".ppx":
            raise ValueError("Output must have a .ppx extension.")
        root = ET.parse(args.input).getroot() if args.input is not None else fresh_profile()
        domains = [domain for preset in args.preset for domain in PRESETS[preset]] + args.domain
        exact = [domain for preset in args.preset for domain in EXACT_PRESETS.get(preset, ())]
        stage(root, args.name, domains, args.host, args.port, args.direct_app, args.replace_rule,
              exact_domains=exact)
        # Serialize first, then create exclusively. Never truncate an existing profile.
        data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        with args.output.open("xb") as out:
            out.write(data)
    except (ValueError, OSError, ET.ParseError) as error:
        parser.exit(2, f"{error}\n")
    print(f"Staged {args.output.name}; load it in the Windows desktop session.")


if __name__ == "__main__":
    main()
