---
name: proxifier_unified_manager
description: Configure, inspect, and troubleshoot scoped Proxifier rules on macOS v3 or Windows v4, including app matching, browser OAuth, combined domain rules, upstream proxies, and LAN listener checks.
---

# Proxifier Unified Manager

Identify the **target computer**, OS, Proxifier edition/version, and the existing upstream before changing anything. A Mac used to SSH into Windows is only the connection host. Confirm whether the user wants inspection or a change; don't enable LAN sharing, change system proxy/DNS/firewall, buy a license, or install software when they only asked for a rule or a status check.

- **macOS / Proxifier v3**: Use [macOS workflows](references/macos-workflows.md) with `scripts/manage_rules.py`. See [macOS app patterns](references/macos-app-patterns.md) for helpers and upstream discovery.
- **Windows / Proxifier Standard v4**: Use [Windows workflows](references/windows.md) and `scripts/windows_profile.py` to stage a new PPX from the current profile. Load and verify it on the Windows machine. Do not run the Mac script against a Windows profile.

## Choose the narrowest match

- Use an executable **name**, without an absolute path, for app-only rules unless path disambiguation is necessary and agreed. Discover relevant helper processes instead of proxying a shared runtime for every app.
- Prefer a **destination-domain rule** for login or a service used by an app, helper, and browser. Windows Proxifier combines the app and target fields with **AND**, not OR. For one rule covering Antigravity and Google sign-in, leave Applications blank and combine the domains in Targets; don't also require `Antigravity.exe`. Keep loopback OAuth callbacks direct.
- Keep the upstream proxy process and its local listener direct to avoid loops. Preserve unrelated rules, precedence, and default action. Back up/export the active profile before modifying it.
- Verify the upstream and active rule separately, then test a representative connection without supplying a proxy override. Report what matched, what still goes direct, and whether only connectivity or actual login was verified. Never handle credentials or assume a network change fixes account/eligibility errors.
