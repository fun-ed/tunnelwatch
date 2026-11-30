# TunnelWatch

TunnelWatch is a native macOS menu-bar monitor for internet egress, DNS, STUN and HTTPS reachability. It runs in the background while the menu-bar app is open. Click the menu-bar item to open the status panel. Use the refresh icon to sample now or the options button to set polling to 5 seconds, 15 seconds, 1 minute or 5 minutes. The default is 1 minute. A manual refresh starts immediately or queues one follow-up if probes are already running. The shield icon marks unexpected results or invalid expectations.

The menu bar shows the ChatGPT icon with its exit flag, the Claude icon with its exit flag, and a globe with the general internet exit flag. Service flags come from each service's trace. The general flag uses the IPv4 HTTPS observation, then IPv6 when IPv4 has no country result. A dash indicates missing country data. See the status legend below. Hover over a value to read the full result. The footer shows the installed version and links to GitHub.

<img src="docs/status-panel.png" width="350" alt="TunnelWatch status panel with sample network values">

The screenshot uses masked example addresses and a sample VPN name.

| Symbol | Meaning |
| --- | --- |
| `200 ✓` | The HTTPS request succeeded. |
| `302 ↗` | The site returned an HTTP redirect. |
| `403 ⚠` / `429 ⚠` | The site denied access or rate-limited the HTTPS request. |
| `IP ✓` | The observed address matches the comparison target. |
| `IP ⚠` | The observed address differs from the comparison target, or the expectations file could not be loaded. |
| `↻` | The displayed value changed at the shown time. |
| Country flag | Approximate location reported for the address. DNS resolver flags use Net.Coffee country data when available. |

## Install

TunnelWatch supports macOS 13 or later on Apple silicon and Intel. Download `TunnelWatch-macOS-universal.zip` from the [latest GitHub release](https://github.com/fun-ed/tunnelwatch/releases/latest), unzip it, and move `TunnelWatch.app` to `/Applications`. Open it to start monitoring. To launch it at login, add it under **System Settings → General → Login Items**.

To upgrade, quit the running copy from the menu bar, replace `/Applications/TunnelWatch.app` with the new app, and open it again. Your polling preference and files in the Expectations folder are preserved.

The release is ad hoc signed. macOS Gatekeeper may block the downloaded build because it has no Developer ID signature or notarization. To build a local copy, use the instructions below.

## Build from source

Use Xcode or Command Line Tools with Swift 6 and a macOS SDK that targets both architectures. The script builds and ad hoc signs a universal app in a temporary directory and prints its path.

```sh
app="$(./build.sh)"
"$app/Contents/MacOS/TunnelWatch" --check
open "$app"
```

To keep a source-built copy, quit any running copy and move the new app to `/Applications`.

The offline `--check` command exercises address normalization, expectations, change tracking and response parsing. Run the same executable with `--probe` in a macOS desktop session for one live sample. It reports probe availability and HTTP status codes with addresses and profile labels omitted.

## Architecture

TunnelWatch runs a probe cycle on the selected interval or on demand. It compares the results with optional local expectations and updates the menu bar. The [editable architecture diagram](docs/architecture.drawio) shows the probe paths and which data stays on the Mac. The [changelog](CHANGELOG.md) lists release changes.

Open **FQDNs** from the options button to see the hosts used by each probe. Without a local reference, the FQDNs menu shows a starter list of public ChatGPT, OpenAI, Claude, and Anthropic domain suffixes. Choose **Edit Routing Domains** to change the exact domains and suffixes. Saving both lists empty clears the reference. Removing the local file restores the starter list. Saving writes the app’s local reference. You can also put or link a `routing-domains.json` file in the Expectations folder. Saving through the editor replaces a link with an app-local copy and preserves the original target. Use `domain` for exact matches and `domain_suffix` for domains and their subdomains. The app reads the file when you open the submenu. The reference may differ from your VPN client's active rules.

The routing reference labels known exact hosts for Antigravity CLI (`agy`) and Devin. The starter list includes both groups. When you supply a local file, each group shows the matching exact hosts from that file.

Use `--check` to validate a build and `--probe` to sample the current connection. For a VPN change, also verify the active profile and run that VPN's own route and protocol tests. A successful sample covers the tested destinations. Checking DNS blocking or a failover window requires dedicated probes for those cases.

## Set your expectations

From the options button, choose **Edit Expectations**. Enter IP addresses or DNS names separated by commas or spaces. Choose IPv4 only, IPv6 only, or dual-stack separately for each list, then save. You can also edit `expectations.json` in `~/Library/Application Support/TunnelWatch/` via **Open Expectations Folder**. Keep this file private and outside the source tree.

```json
{
  "expectedEgress": [],
  "expectedServiceEgress": ["primary.example.net", "backup.example.net"],
  "expectedDNS": ["192.0.2.53"],
  "expectedLocal": [],
  "families": {
    "expectedServiceEgress": "ipv4",
    "expectedDNS": "ipv4"
  }
}
```

Each list accepts literal IPv4 and IPv6 addresses as well as fully qualified DNS names, such as `primary.example.net`. At each refresh the app asks the macOS system resolver for IPv4 and IPv6 answers and compares the normalized addresses. If a name has no usable answer, the affected list shows a warning and its comparison is suspended until a later refresh succeeds. Omitted or empty lists leave that comparison unconfigured. The default mode is `dualStack`. The `families` object also accepts `ipv4` and `ipv6`. These modes filter comparisons and leave all observations visible. If no observation matches the selected family, there is no match or mismatch verdict. DNS mode refers to the resolver’s observed IP address, independent of whether a test query requests an A or AAAA record. An invalid file suspends comparisons and shows a warning.

| Setting | What it compares |
| --- | --- |
| `expectedEgress` | General public HTTPS exits, native STUN and WebRTC server-reflexive addresses. With an empty list, the app compares each STUN result with the general HTTPS exit for its address family when both are available. |
| `expectedServiceEgress` | Claude and ChatGPT trace exits. Configure this separately when traffic to those services should use a different exit. |
| `expectedDNS` | Recursive resolver addresses observed by the authoritative DNS test service. This may differ from a router or stub resolver address configured on the Mac. |
| `expectedLocal` | IP addresses from embedded WebKit host candidates and source addresses macOS exposes for native STUN sockets. Include normal local and tunnel addresses for the interfaces you use. |

## Read the results

- **VPN profile** shows connected service names that macOS exposes through SystemConfiguration. Client-internal profiles may show **Exact label unavailable**. Primary routes and observed exits provide independent evidence. A switch between protocols or profiles that share an exit IP and report the same system routes and labels is indistinguishable. Primary-route observations cover the system's reported interface and gateway and can miss routes scoped to a destination or app.
- **Public IPv4 and IPv6** are reported by family-specific `ident.me` HTTPS endpoints. Flags are based on the provider's IP geolocation. The menu marks changes to the last successfully observed addresses, flags, system routes and profile labels during the current run. Failed probes show **Unknown** and the next successful response can still be compared with the last successful one.
- **DNS resolver egress** uses fresh names and the macOS resolver to contact the `ip.net.coffee` authoritative test service, then fetches the observed recursive resolver addresses and their available country codes over HTTPS from the same provider. Split DNS, browser DNS-over-HTTPS and other queries can take different paths.
- **STUN and WebRTC** send UDP binding requests to `ident.me`. Native STUN measures the app's UDP exit. The embedded WebKit peer connection gathers its own public server-reflexive and host candidates. An mDNS name indicates the corresponding host address was masked. Missing data stays **Unknown**. Other browsers may apply different WebRTC policies and network routes.
- An unexpected DNS or STUN address is evidence of a possible leak or a different routing policy. An expected result describes the traffic actually sampled.
- **Claude and ChatGPT** report HTTPS status and egress per host. Unauthenticated HEAD requests to `claude.ai`, `downloads.claude.ai`, `claude.com`, `platform.claude.com` and `chatgpt.com` show redirects, access limitations or other HTTP replies. A separate `/cdn-cgi/trace` request to each host measures its visible exit, with its own change timestamp. Egress is **Unknown** if a trace is unavailable or blocked. Account access and browser behavior require testing in the browser.

TunnelWatch stores the chosen interval in macOS preferences. Observed addresses, routes, flags and change history stay in memory until quit. The app sends no telemetry and the local expectations are used only for local comparison. Probe services see the requests they handle and the source addresses visible to them.

The product icons identify the destinations being monitored. Their marks belong to their respective owners. [ChatGPT favicon](https://chatgpt.com/cdn/assets/favicon-48x48.7d42b2e65f.png) · [Claude favicon](https://claude.ai/favicon.ico)
