# Xaenchan's sctl privacy fork

## Lineage and purpose

- Upstream: [scriptscat/sctl](https://github.com/scriptscat/sctl), GPL-3.0.
- Initial privacy implementation: v0.4.0, upstream commit
  [cba6195](https://github.com/scriptscat/sctl/commit/cba61950d535e48682f7eeb372aae4438db4813d).
- First integration into this fork: upstream commit
  [832530a](https://github.com/scriptscat/sctl/commit/832530a5929304bd70445a53024890c872f82fc8),
  retaining the newer daemon and connection-error handling.
- Fork owner and contributor: [Xaenchan](https://github.com/Xaenchan), with AI-assisted implementation.
- Privacy policy/menu version: 1.0.0. Policy file schema version: 1.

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

The menu edits the JSON beside the executable. The next MCP call reloads the file; missing, malformed or
invalid settings deny the call. A new menu session is unnecessary for the MCP client to see an update.
Use one menu at a time; concurrent settings edits may overwrite one another.

| Menu | Behavior |
|---|---|
| 1 — Blocked hosts | Exact hostname, `*.example.org` for subdomains, or `*` for all web hosts. Add the apex and wildcard separately to cover both. Ports are ignored. Use ASCII hostnames (punycode if needed), without scheme or path. Enter `-N` to remove rule N. |
| 2 — Protected script UUIDs | Find UUIDs with `sctl get` or `Script-IDs.bat`. Conceal protected entries and deny direct source, metadata, logs and changes. New installs are denied whenever this list is nonempty to avoid replacement. Reapply protection if reinstalling changes a UUID. |
| 3 — Secret patterns | Add Go regular expressions such as `(?i)customer-[0-9]{6,12}`. Matching text is replaced with `[redacted]`. Use patterns rather than actual secret values. |
| 4 — Read-only | Toggle read-only and revoke the current grant. Direct script changes, page input/navigation, recording start/clear, evaluation and screenshots are denied. Reads can still attach the debugger, and stop/detach are allowed. |
| 5 — Temporary grant | Grant additional page access to an exact hostname, wildcard subdomains or all nonblocked hosts for 1–120 minutes (default 30). Confirm YES. One grant at a time, persisted as a Unix expiry timestamp. |
| 6 — Revoke | Clear the grant. Expiry/revocation affects future calls and can withhold an in-flight elevated result. Already executed actions cannot be undone. |

The blocklist takes precedence over grants. Read-only must be off for an effective grant. Grants allow
JavaScript evaluation and unmasked screenshots; usual structured/text redaction and network-body restrictions
remain active.

### JSON policy

The shipped [starter policy](../scripts/privacy/sctl-privacy.json) is the example and default configuration.
Fields: `version` (required, 1), `readOnly`, `blocked`, `protected`, `patterns`, `scope`, and `until`.
Unknown fields and invalid patterns are rejected. Keep the local copy out of source control or shared archives
because custom rules may reveal private information. The menu validates and replaces the file in the same
directory. No policy-modification MCP tool is registered.

## Normal MCP capabilities

- List scripts and read metadata, source, search results and logs for unprotected UUIDs. Browser-approved edits,
  toggle, deletion and inline source installations remain available in normal mode, subject to local rules.
- List tabs, open permitted sites, take accessibility snapshots, interact with pages, navigate via goto/reload,
  wait, inspect filtered console/network records, and manage debugging.
- Use explicit `tabId` for page and debug calls. Specify a browser if more than one paired instance is online.
  The current host is looked up before forwarding and inspected again before returning most successful page
  results. A change of host generally causes the result to be withheld.
- Network details provide an allowlist of ordinary headers (content type, length, encoding, cache control,
  accept, accept encoding and vary). Neither request nor response body is fetched for MCP debug details.
- Raw CDP (including endpoints), cookie operations, history, downloads, browser-data management, file upload,
  URL-based installs, direct background script execution, tabs close/activate and other unlisted operations are
  denied. Some blocked tools still appear in the upstream MCP tool catalog.

Returned JSON is filtered before text and structured MCP serialization. The filter strips recognized HTTP(S)
query strings/fragments, masks recognized authentication/secret patterns and drops sensitive fields and identified
blocked records. Source code is also filtered; a redacted source response may not be byte-for-byte identical
to the installed script. Use precise content anchors and inspect approval screens before making edits. Errors
are simplified to avoid disclosing sensitive data.

## Security boundary and limitations

The policy wraps the **MCP client caller**, not the daemon or the browser network stack. The original CLI/control
API can bypass it. Keep the control token, local policy and executable away from untrusted processes. Do not
give AI clients unrestricted shell access to the same installation if relying on the filter.

The site restriction checks local tab metadata and identifies blocked records by their URL fields. It is not
network isolation: redirects, frames, subresources, concurrent navigation, allowed-page JavaScript and approved
userscripts can still reach blocked sites. Tab enumeration may inspect blocked metadata locally. Records in
the browser or local daemon can retain raw information. Grant expiry does not stop running code or undo actions.

Text redaction is best-effort. Arbitrary secrets, personal text, encoded or split data, visual data and inferences
from search results may escape filtering. A temporary grant intentionally enables arbitrary page evaluation and
unmasked screenshots for that scope. Keep particularly sensitive logins out of the test profile and use
network-level restrictions when a site must never be reached. Existing extension approvals still matter.

## Source map and rationale

| Area | Source | Rationale / upstream integration concern |
|---|---|---|
| Headers-only mode | `internal/daemon/page/debug.go`, `netlog_test.go` | Upstream fetches POST data even with response body disabled. The additional internal input skips both fetches for privacy calls while preserving CLI behavior. Keep the daemon and MCP builds in sync. |
| Policy and request gate | `internal/client/mcpserver/privacy.go`, `internal/cli/mcp.go` | Single shared wrapper around BridgeCaller checks host, script UUID, action and expiry before forwarding. Deny unrecognized operations by default. Keep the wrapper wired to the actual MCP client. |
| Response filter | `internal/client/mcpserver/privacy_filter.go`, `privacy_test.go` | Sanitize before both MCP output representations. Filter nested records and safe headers; keep the image exception limited to granted screenshots. Preserve numeric values and discard unsafe error detail. |
| Page tool descriptions | `internal/client/mcpserver/page.go` | Describe the explicit target, grant and headers-only conditions to agents. Check descriptions whenever tool definitions change. |
| Local menu | `internal/cli/privacy.go`, `internal/cli/cli.go`, `scripts/privacy/` | Local-only management, no background process or dependency. Expiry is persisted rather than maintained by a timer. The menu is not an MCP tool. |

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
  -ldflags "-s -w -X github.com/scriptscat/sctl/internal/cli.Version=0.4.0-privacy.1.0.0" \
  -o sctl.exe ./cmd/sctl
```

The version above denotes the initial privacy build. For newer upstream versions, update the version label.
Follow the setup steps to copy the policy and launchers. Cross-compilation does not demonstrate runtime
compatibility: test on the target Windows installation with the intended browser and tunnel. Upstream release
builds use standard Go unless the workflow is explicitly changed.

## Rollback

Stop the daemon and tunnel, restore the previous executable and restart. Original sctl ignores the policy
file and returns to upstream access behavior. Preserve policy and pairing data for future reinstalls.
