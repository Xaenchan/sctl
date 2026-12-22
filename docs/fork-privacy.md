# Xaenchan's sctl privacy fork

## Lineage and purpose

- Upstream: [scriptscat/sctl](https://github.com/scriptscat/sctl), GPL-3.0.
- Initial privacy implementation: v0.4.0, upstream commit
  [cba6195](https://github.com/scriptscat/sctl/commit/cba61950d535e48682f7eeb372aae4438db4813d).
- First integration into this fork: upstream commit
  [832530a](https://github.com/scriptscat/sctl/commit/832530a5929304bd70445a53024890c872f82fc8),
  retaining the newer daemon and connection-error handling.
- Fork owner and contributor: [Xaenchan](https://github.com/Xaenchan), with AI-assisted implementation.
- Privacy policy/menu version: 1.5.0. Policy file schema version: 2.

The intended environment is a separate browser profile used for AI-assisted userscript development, potentially
signed in to test sites. Reduce accidental disclosure while preserving ordinary page inspection and debugging.
This fork does not change ScriptCat or sctl Browser extension protocols, pairing, credentials, or their approval
authority. Existing local CLI commands retain upstream behavior.

## Setup

Build the fork from source using the [development guide](./development.md) or the legacy Windows instructions
below. Stop both the tunnel (if present) and daemon before replacing the executable. Back up the existing
executable and retain the established pairing data and tunnel configuration.

Copy the following files from [scripts/privacy](../scripts/privacy/) alongside the compiled executable:

- `sctl-privacy.json` — starter policy with example login/payment host blocks. Review and customize it.
- `Privacy.bat` — launches the local menu on Windows.
- `Script-IDs.bat` — lists script UUIDs using the unrestricted local CLI on Windows.

Do not overwrite an existing customized policy during an update. Use a user-controlled installation directory
that the MCP process can read and the local owner can write. Keep the executable and policy together. The
settings path is resolved from the executable, independent of the working directory or `--data-dir`.
Run `sctl privacy` from a terminal on any supported platform, or double-click `Privacy.bat` on Windows.

Restart the daemon and tunnel using the same updated executable. The existing MCP command remains `sctl mcp`.
No extension changes, new API key, new pairing, additional service or background policy manager are necessary.
An old daemon must not be mixed with a new MCP client: its debug handler may not honor `headersOnly`.
Official upstream installers and release artifacts do not contain this policy. The fork's upstream release
workflow is unchanged and does not package these extra files automatically.

## Configuration

Run `sctl privacy` or open `Privacy.bat`. The menu displays active and expired rules. Choose 1 to enter one
or several rules separated by spaces. Changes apply on the next MCP call. No confirmation or restart is
needed. Option 2 protects script UUIDs, 3 edits custom Go regex patterns, 4 toggles global read-only,
5 checks a hostname, 6 removes exact rule entries, and 7 changes settings. The menu and CLI share the same validator and file.
Keep one settings editor open at a time. A missing or unreadable policy denies MCP calls.

### Five levels

| Level | Website access | Debugging and cookies |
|---|---|---|
| 1 Full | Page actions, JavaScript, screenshots and upload. No text masking for level 1 data. | Raw site details and URL-specific cookie reads and writes. Other hosts retain their own restrictions. |
| 2 Standard (default) | Snapshots, page interactions, navigation, JavaScript and unmasked screenshots. | Filtered console, network details, text bodies and URL-specific cookie reads. |
| 3 Limited | Snapshots, interaction and navigation. No JavaScript evaluation, screenshots or upload. | Filtered console, network metadata and selected headers. No cookies or bodies. |
| 4 Inspect | Snapshot and wait without activation. Debug stop and detach remain available for cleanup. | No console, network inspection, input or navigation. |
| 5 Block | Hide matching tabs and reject direct access. | Hide identified records and reject direct cookie and debug access. |

Use an explicit tabId from tabs_list and select a browser if multiple instances are online.
The browser-wide scope is `*`. A **global** level 1 with no active stricter rules, protected UUIDs or
read-only/script-access override passes through the upstream tools, including raw CDP, cookie enumeration, history and
background script execution. Those operations cannot be confined to a site, so a single host set to level 1
does not unlock them. An active `*=5` rule stops all MCP access; `defaultLevel=5` instead allows explicitly listed sites and
filtered browser/tab discovery when an active exception exists. Native approvals and pairing still apply.

Scripts have no single origin. Their permissions follow the effective global level, with the optional
`scriptAccess` restriction below. At levels 2 and 3, allow list,
metadata, source, search, logs, inline installation and edit/toggle/delete requests. At level 4, only the
read operations remain. Protected UUIDs are hidden and direct operations on them denied. Any protected
UUID disables installs to avoid replacement. ScriptCat applies its own source-disclosure and write policy.
Review the proposed edit in the extension and accept or reject it when prompted. A site grant cannot approve
an edit. Use Script-IDs.bat to see UUIDs locally.

### Commands and shortcuts

From the installation directory, run the following examples individually. Privacy.bat also accepts the
arguments after `privacy`. In PowerShell, quote wildcard arguments. In the interactive menu omit quotes.

```text
sctl privacy list
sctl privacy settings
sctl privacy settings defaultLevel=3 defaultGrantMinutes=60 scriptAccess=read-only
sctl privacy check app.example.org
sctl privacy set app.example.org=1:30 *.example.net=3:-1
sctl privacy set example.org=5:-1 *.example.org=5:-1
sctl privacy set *=4:60
sctl privacy remove app.example.org
sctl privacy grant app.example.org=120
sctl privacy revoke app.example.org
sctl privacy revoke /all
```

- Syntax is `host=level:minutes`. Use 1–90000 minutes or -1 indefinitely. Without a duration, level 1
  uses defaultGrantMinutes (initially 30) and levels 2–5 persist. Each host has one slot. Setting it replaces its previous
  entry. Expiry falls back to remaining rules or defaultLevel, without restoring a replaced entry.
- `grant` is shorthand for level 1. A bare host or pasted web URL uses defaultGrantMinutes. Use hostnames for
  custom durations. `revoke /all` removes level 1 entries only. `remove` deletes any named rule.
- Keep a Windows shortcut targeting `J:\sctl\sctl.exe privacy set app.example.org=1:30` for repeated use.
  Only the local owner should change permissions. A denied tool can suggest a command to the owner.
- Exact hostnames cover all ports. Use ASCII or punycode. Wildcard subdomains exclude the apex.
  Any active matching block wins, then exact host, longest matching wildcard, global rule and default.
  Read-only raises levels 1–3 to 4. It does not erase timers. Check the effective level after changes.

### General settings

| Setting | Values | Default | Effect |
|---|---|---|---|
| `defaultLevel` | 1–5 | 2 | Fallback for hosts with no active matching site rule. Level 5 is useful as an allowlist; add explicit exceptions. |
| `defaultGrantMinutes` | 1–90000 or -1 | 30 | Duration of new level 1 rules when omitted; -1 is indefinite. Does not change existing timers. |
| `scriptAccess` | inherit, read-only, blocked | inherit | Restrict direct MCP script tools independently of website permissions. Read-only allows script inspection but not edits, toggles, installs, deletes or execution. Blocked denies all direct script tools. Neither option relaxes the global level, protected UUIDs or native approvals. |
| `readOnly` | true, false | false | Global override raising levels 1–3 to 4, including script access. |
| `unrestrictedBrowserTools` | true, false | false | Opt in to advisory browser-wide operations; see below. |

Use menu option 7 or `sctl privacy settings key=value`; multiple settings can be changed together.
An active wildcard `*` rule takes precedence over defaultLevel, even if set by an earlier release.
Remove it with `sctl privacy remove "*"` if you want the new fallback to apply. A matching level 5
site rule always wins. The effective global level is displayed separately from the fallback.
Script access overrides normally disable unrestricted browser-wide tools, since these cannot enforce
the narrower scope. Script access restrictions are not a sandbox for JavaScript already running
on allowed pages.

### Unrestricted browser tools (optional)

Set `unrestrictedBrowserTools` to true to remove the extra fork-level restrictions on browser-wide tools.
This is intended for a dedicated testing profile, especially with default level 1 and a few site exceptions.

```text
sctl privacy settings unrestrictedBrowserTools=true
sctl privacy settings unrestrictedBrowserTools=false
```

With this enabled, browser operations such as window/tab management, bookmarks, history, browser-wide cookies,
extensions and raw CDP endpoints can run even when individual site rules are restrictive. Existing page actions,
URL-specific cookies and tab opening/listing still enforce their site rules and normal redaction. Raw
`cdp_send` requires an explicitly selected level 1 tab. New browser-wide operations that have a single explicit
URL require that URL to be level 1. Unscoped tools can return unfiltered data or affect blocked sites; they
cannot reliably enforce site rules. Global read-only and an effective global level 5 disable the override.
Independent direct userscript protections and upstream approvals remain unchanged.

The read-only MCP tool `privacy_permissions` returns the **current** default, active rules, expiry, effective
global/script levels and override state. MCP initialization instructions and tool descriptions tell AI clients
to consult it before browser-wide operations, respect the configured restrictions, use narrower tools where
possible, and request a local grant rather than bypassing a restriction. No custom patterns or protected UUIDs
are returned by the tool. A client may ignore this guidance: this mode is advisory for unscoped operations,
not a new security boundary. Raw CDP can access every tab and bypass site filters, and an endpoint already
created is not revoked merely by changing the setting; close it locally or stop the daemon to revoke access.
Do not enable this mode on a browser containing sensitive accounts or data that must never be exposed.

### Transparent unrestricted mode

With `defaultLevel=1`, `unrestrictedBrowserTools=true`, no active level 2–5 site rules, read-only disabled,
no protected scripts, and `scriptAccess=inherit`, a new MCP server exposes the original tool list and
descriptions without fork-specific instructions or the `privacy_permissions` tool. Expired rules and
level 1 site entries do not prevent this mode; custom patterns are inactive at level 1 as before.
Native ScriptCat approvals and upstream browser controls still apply.

The MCP metadata is selected once at server startup. Runtime policy loading and enforcement remain active
on every call. If restrictions are added during a transparent session, site checks take effect immediately,
and advisory browser-wide operations that would otherwise bypass those checks are suspended until the server
is restarted with guidance enabled. Restart the MCP server/tunnel (and refresh the client tool list if cached)
when switching into or out of transparent mode. Previously opened raw CDP endpoints retain the existing
lifetime and must be closed separately. No new configuration field or schema migration is required.

### File format and migration

The [starter policy](../scripts/privacy/sctl-privacy.json) uses schema 2. A host maps to a level and an
absolute RFC3339 timestamp with timezone, or numeric -1. Absolute expiry survives restarts. Example:

```json
{
  "version": 2,
  "defaultLevel": 2,
  "unrestrictedBrowserTools": false,
  "defaultGrantMinutes": 30,
  "scriptAccess": "inherit",
  "sites": {
    "app.example.org": {"level": 1, "until": "2027-01-15T18:00:00+01:00"},
    "*.example.net": {"level": 5, "until": -1}
  },
  "protected": [],
  "patterns": [],
  "readOnly": false
}
```

Existing version 2 files without the optional settings keep the old defaults. No schema change is required.
Older executables reject the new fields; retain a backup policy for rollback.

Version 1 files migrate in memory and save as version 2 on the next menu or CLI change. Blocks become level 5,
old grants become level 2 and requireEvalGrant becomes a global level 3 rule when true. Otherwise level 2
is the new default, enabling screenshots, filtered cookie reads and text bodies even with older policies.
Back up the old policy for rollback. Never commit private settings or actual credentials as patterns.

## Security boundary and limitations

Only the MCP caller is filtered. The standalone CLI, local daemon buffers and browser retain upstream access.
At level 2, recognized tokens, password assignments, sensitive query parameters, authentication headers and
custom patterns are filtered. For cookie list/get, provide a specific HTTP(S) URL. Sensitive-looking cookie
names and HttpOnly cookies have their values masked. Ordinary values can be visible. Network details check
the request, page and frame hosts before requesting bodies. The stricter level applies. Request text can
be returned by default. Ask for body=true for response text. Binary bodies marked base64 are masked at level 2.
Level 3 strips recognized URL queries and fragments and returns only selected headers.

Redaction is best effort. Unrecognized or encoded secrets, page content, screenshots and scripts can reveal
private information. JavaScript can read and change the signed-in page, including sending requests. Host checks
cannot stop redirects, embedded content, simultaneous navigation or code already running. A block controls
direct MCP operations, not network traffic. Keep sensitive sites out of the testing profile. Inspect edits
locally because filtered source may contain redaction markers. Never substitute those markers for live values.

## Source map and rationale

| Area | Source | Rationale / upstream integration concern |
|---|---|---|
| Headers-only mode | `internal/daemon/page/debug.go`, `netlog_test.go` | Upstream fetches POST data even with response body disabled. The additional internal input skips both fetches during preflight and at level 3 while preserving CLI behavior. Keep the daemon and MCP builds in sync. |
| Policy and request gate | `internal/client/mcpserver/privacy.go`, `internal/cli/mcp.go` | Single shared wrapper around BridgeCaller checks host, script UUID, action and expiry before forwarding. Deny unrecognized operations by default. Keep the wrapper wired to the actual MCP client. |
| Response filter | `internal/client/mcpserver/privacy_filter.go`, `privacy_test.go` | Sanitize before both MCP output representations. Filter nested records and safe headers; keep raw images limited to levels 1 and 2. Preserve numeric values and discard unsafe error detail. |
| Page tool descriptions | `internal/client/mcpserver/page.go` | Describe the explicit target, grant and headers-only conditions to agents. Check descriptions whenever tool definitions change. |
| Local menu | `internal/cli/privacy.go`, `internal/cli/cli.go`, `scripts/privacy/` | Local-only management, no background process or dependency. Expiry is persisted rather than maintained by a timer. The menu is not an MCP tool. The separate `privacy_permissions` tool in `privacy_guidance.go` is read-only and supplies current policy information. |

## Upstream synchronization checklist

Start from an up-to-date fork checkout. Add an upstream remote if one does not exist:

```bash
git remote add upstream https://github.com/scriptscat/sctl.git
git fetch upstream
git log --oneline HEAD..upstream/main
git switch -c merge-upstream
git merge upstream/main
```

Integrate upstream on a review branch first; preserve existing fork commits and do not replace the fork's
history with upstream. Review the diff against the prior fork and the new upstream, including files in the
source map. In particular:

1. Verify every MCP route still uses the policy wrapper, including new tool registration paths and raw CDP
   endpoints. Review new actions deliberately before permitting them.
2. Check request target resolution and multi-browser result shapes; preserve explicit tab selection, blacklist
   precedence and grant expiry. Review changes to redirect, iframe and navigation behavior.
3. Review new response formats and secret-bearing fields, structured results, error paths, headers and bodies.
   Confirm that the internal headers-only signal continues to reach the actual daemon handler.
4. Keep policy compatibility, default-deny behavior and the local menu. Never publish actual customized settings.
5. Run the existing suite plus the privacy regression cases, then test a local MCP connection and harmless
   browser tab with allowed/blocked hosts, recorded requests, read-only and temporary grants.
   Follow [development](./development.md) and [verification](./verification.md).
6. Update this guide and the README when behavior or baseline changes. Keep upstream-only instructions
   distinguishable from the fork workflow. Merge the reviewed branch when the checks pass.

## Legacy Windows build

The privacy modification was originally cross-compiled for Windows 8.1 x64 using
[thongtech/go-legacy-win7 v1.27.5-1](https://github.com/thongtech/go-legacy-win7/releases/tag/v1.27.5-1)
(Go 1.27.5). This is a separate compiler fork. Use a trusted toolchain and review its compatibility changes.
From the sctl source directory on Linux, put that toolchain's bin directory on PATH (and set GOROOT if needed):

```bash
export GOTOOLCHAIN=local
GOOS=windows GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X github.com/scriptscat/sctl/internal/cli.Version=0.4.0-privacy.1.5.0" \
  -o sctl.exe ./cmd/sctl
```

The version above denotes this privacy build. For newer upstream versions, update the version label.
Follow the setup steps to copy the policy and launchers. Cross-compilation does not demonstrate runtime
compatibility: test on the target Windows installation with the intended browser and tunnel. Upstream release
builds use standard Go unless the workflow is explicitly changed.

## Rollback

Stop the daemon and tunnel, restore the previous executable and restart. Original sctl ignores the policy
file and returns to upstream access behavior. Preserve policy and pairing data for future reinstalls.
