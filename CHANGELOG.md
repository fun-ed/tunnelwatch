# Changelog

## 1.5.0

- Group Antigravity CLI (`agy`) and Devin hosts in the FQDNs menu and include their public hosts in the default routing reference.

## 1.4.0

- Probe `downloads.claude.ai`, `claude.com`, and `platform.claude.com` on each refresh and report each host's HTTPS status and available exit.
- Include public Google and Microsoft sign-in, hCaptcha, and Claude artifact hosts in the default FQDN reference.
- Handle Command-Q when the TunnelWatch panel has keyboard focus.

## 1.3.0

- Added **Edit Routing Domains** for the local FQDN reference, with editable ChatGPT and Claude defaults.
- Added **Edit Expectations** to enter IP addresses or DNS names and choose IPv4, IPv6, or dual-stack comparisons for each list, including recursive DNS resolvers.
- Resolve expected DNS names on each refresh through the macOS system resolver. An unresolved name suspends comparison for its list and shows a warning.

## 1.2.1

- Fixed an intermittent focus issue that could close the panel immediately after a menu-bar click.
- Show country flags beside DNS resolver addresses when Net.Coffee provides a country code.
- Documented the HTTP status and routing symbols.

## 1.2.0

- Replaced the translucent status menu with a compact, opaque panel. Service rows combine HTTPS status and exit information, with symbols for checks, warnings, and changes.
- Added a globe beside the general exit flag and reduced spacing between status icons.
- Added the installed version and a GitHub repository link to the panel footer.

## 1.1.0

- Added an **FQDNs** submenu that lists the hosts used by IPv4 and IPv6, DNS, STUN, WebRTC, ChatGPT, and Claude probes.
- The submenu can read a local `routing-domains.json` and show exact domains and domain suffixes separately. The file stays on the Mac and is a reference for routing policy.

## 1.0.0

First public release.

- Native macOS menu-bar monitor with manual refresh and intervals of 5 seconds, 15 seconds, 1 minute, and 5 minutes.
- General IPv4 and IPv6 exits, DNS resolver observations, native STUN, and WebKit WebRTC ICE probes.
- Separate ChatGPT and Claude HTTPS checks, exit addresses, and country flags alongside the general exit flag.
- Optional local expectations for general traffic, service traffic, DNS, and local addresses. Probe observations stay in memory.
- Custom macOS app icon and universal builds for Apple silicon and Intel. Requires macOS 13 or later.

The release is ad hoc signed and has no Developer ID signature or notarization. See the [installation and source build instructions](README.md#install).
