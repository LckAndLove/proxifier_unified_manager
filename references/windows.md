# Windows · Proxifier Standard v4

## Inspect the actual target

1. Use PowerShell on Windows (or the user's existing authenticated SSH route) to confirm `$env:COMPUTERNAME`, the Windows account that owns the profile, and the running proxy process/listener. `Get-Process` and `Get-NetTCPConnection -State Listen` show process ownership. A wildcard listener does not by itself prove LAN reachability; if asked, test that port from another device. On the same PC use loopback rather than its LAN address.
2. Test the detected SOCKS5 port with `curl.exe --proxy "socks5h://127.0.0.1:<port>" -sS -o NUL -w '%{http_code}' https://accounts.google.com/`. A 200 or redirect verifies upstream reachability, not Proxifier matching or login. Use the actual host/port and protocol, not a remembered default.
3. Inspect the active profile in the Proxifier window. Export/back up via **File → Export Profile** (or use the known active file in `%APPDATA%\Proxifier4\Profiles`). Never publish actual PPX files: they can contain encrypted passwords, internal hosts, and identifying paths.

## Stage one domain rule, then load it

For the Antigravity standalone app plus Google login, use the preset. It includes Antigravity, Google Accounts/APIs/static assets, and common Google services; it does not route arbitrary traffic from the app. The browser and app both match at the destination, with no executable path requirement. Use a narrower repeated `--domain` list when only a few destinations are requested.

```powershell
# Replace values with the existing profile, desired new filename and detected port.
py -3 scripts/windows_profile.py --input "<active-export.ppx>" --output "<new-profile.ppx>" `
  --preset google-antigravity --port <port> `
  --direct-app verge-mihomo.exe --direct-app clash-verge.exe --direct-app clash-verge-service.exe
```

To include ChatGPT, Codex, OpenAI API and their first-party login/static/file endpoints in that same rule, add `--preset openai` alongside `--preset google-antigravity` (and optionally set `--name "Google + Antigravity + OpenAI"`). The OpenAI preset does not route entire shared identity, billing, or CDN providers. See [OpenAI network guidance](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps) for service-specific troubleshooting and WebSocket requirements.

Add `--preset github` to include GitHub.com, its API, Git over HTTPS, releases/raw assets, Pages, Codespaces domains, GitHub Packages/GHCR, and Copilot endpoints in the same rule. Service-specific endpoints on shared providers are exact matches; this is not a blanket rule for Azure or Microsoft. Use [GitHub network documentation](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference) for extra service or enterprise hosts. Ordinary Git over SSH depends on the proxy allowing the SSH port; the preset does not change Git remotes or SSH configuration.

Omit `--input` only for a genuinely fresh Windows profile. It creates a version 102 PPX with a direct loopback rule and direct default. For an existing profile, pass exact names with repeated `--replace-rule` **only** for old rules the user wants folded in. An existing new-rule name is rejected unless explicitly replaced. Use the actual proxy-core executable names; the example is for Clash Verge/Mihomo. Existing rules otherwise retain priority; review earlier broad or protected rules that might shadow the new rule. If editing an app-only rule by hand, use `Antigravity.exe` for the standalone app; quote filenames containing spaces as literal text in XML (for example `"Some App.exe"`).

Load the staged file via **File → Import Profile**, or run `Proxifier.exe "<new-profile.ppx>" silent-load` from the **signed-in desktop session of the profile owner**. An SSH process can be in session 0: launching the GUI there does not activate the user's profile. Use an authorized interactive session or hand off the import. On first launch, the official evaluation prompt may need **Continue evaluation**; don't purchase a license. Do not edit Proxifier registry internals or replace `Default.ppx` just to apply a new rule.

## Verify and roll back

- Check that the desired profile is active and the rule shows the expected target and SOCKS5 server. Keep Localhost, upstream loops, and the original Default action intact.
- Retry the login page or a public test URL from the actual Windows desktop session **without an explicit proxy argument**, and confirm the destination is shown as proxied in Proxifier's log. Clear only the test command's proxy environment if needed, not the user's global settings. Endpoint reachability is not successful account login.
- If the login page works but sign-in fails, record the exact browser/app error. Distinguish browser redirect/callback, proxy reachability, wrong domain, and account restrictions; don't change system-wide DNS or proxy settings as a default retry.
- If loading fails or routing regresses, load the original profile; do not overwrite it. A mismatched or malformed PPX is a reason to stop and export again, not to change Proxifier binaries or bypass security checks.

[Profile loading](https://www.proxifier.com/docs/win-v4/profiles.html) · [Rule matching](https://www.proxifier.com/docs/win-v4/rules.html) · [Google sign-in hostnames](https://support.google.com/chrome/a/answer/6334001)
