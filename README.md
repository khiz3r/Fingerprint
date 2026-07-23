# Tech Fingerprint — Burp Suite Extension

Passive backend technology fingerprinting for Burp Suite, built on the Montoya API. Detects the server, language, framework, and cloud platform behind each host you browse, from response headers, error pages, cookies, and other in-traffic evidence — no active scanning required.

## Features

- **Passive detection** — analyzes traffic already flowing through Proxy/Repeater/Scanner; no extra requests sent.
- **294 technologies** across **439 evidence rules**, covering:
  - `SERVER` — web servers (nginx, Apache, IIS, etc.)
  - `LANGUAGE` — backend languages/runtimes (PHP, ASP.NET, Node, etc.)
  - `FRAMEWORK` — application frameworks (Laravel, Django, Express, etc.)
  - `CLOUD_PLATFORM` — hosting/CDN/cloud providers (AWS, Cloudflare, Azure, etc.)
- **Tree-based results view** grouped `host → category → technology → matching request`, with distinct icons per node type and click-through to the underlying request/response.
- **Live host filtering** with match highlighting.
- **Confidence states** per detection (e.g. tentative vs. confirmed) based on accumulated evidence.

## Requirements

- Burp Suite (Community or Professional) with Montoya API support
- Java 17+

## Installation

1. Download the latest `.jar` from [Releases](../../releases) (or build from source — see below).
2. In Burp: **Extensions → Installed → Add**.
3. Extension type: **Java**. Select the `.jar` file.
4. A new **Fingerprint** tab appears in the main Burp UI.

## Building from source

```bash
./gradlew build
```

The output `.jar` is written to `build/libs/`. Load it via **Extensions → Add** as above.

## Usage

1. Browse the target normally through Burp's Proxy.
2. Open the **Fingerprint** tab to see detected technologies grouped by host.
3. Use **Filter hosts** to narrow the tree to a specific domain/subdomain.
4. Expand a technology node to see every request that contributed evidence for it.
5. **Clear results** resets the current session's findings.

## Ruleset

Detection rules live in `technologies.json`, keyed by technology with one or more evidence rules (header match, body regex, cookie name, etc.) and a category (`SERVER`, `LANGUAGE`, `FRAMEWORK`, `CLOUD_PLATFORM`). Contributions and rule corrections are welcome via PR.

## License

MIT (or update to match your chosen license).