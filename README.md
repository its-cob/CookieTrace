# CookieTrace

Maintained by **COB**. CookieTrace is based on the MIT-licensed CookieGuard project by TheJaydenProject; the original licence and copyright notice are retained in `LICENSE`.

[![Mozilla Add-on](https://img.shields.io/amo/v/cookieguard?label=Firefox%20Add-on)](https://addons.mozilla.org/en-US/firefox/addon/cookieguard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-orange.svg)](src/manifest.json)
[![Privacy](https://img.shields.io/badge/Telemetry-None-success.svg)](PRIVACY.md)

**Cookie activity monitoring and local cookie management.**

CookieTrace is an open-source Firefox extension that gives you real-time, transparent visibility into cookie activity and web tracking. Unlike blockers that silently change browser behavior, CookieTrace is built around **user sovereignty**: it classifies risk, exposes hidden activity, and lets you act on it — all from a local audit log that never leaves your device.

[**Install from Firefox Add-ons →**](https://addons.mozilla.org/en-US/firefox/addon/cookieguard/)

---

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [How It Works](#how-it-works)
- [Privacy & Architecture](#privacy--architecture)
- [Permissions Rationale](#permissions-rationale)
- [Contributing](#contributing)
- [License](#license)

## Features

### Cookie Inventory & Management
View cookies across Firefox stores/containers, search the inventory, add cookies, edit cookie attributes, and delete individual cookies. Cookie values are not included in activity history.

### Real-Time Activity Feed
Event-driven architecture built on the `browser.cookies` API surfaces cookie activity the moment it happens — no polling, no delay.

### Heuristic Risk Classification
Cookies are scored **High / Medium / Low** using local cookie-name heuristics, partitioning status, and known tracking/analytics signatures (e.g. `_ga`, `_fbp`, `doubleclick`, `hotjar`). Cookie values are not inspected by the classifier. Firefox cookie-change events do not identify the top-level page responsible. CookieTrace now correlates them with recent matching Set-Cookie response headers when the match is unambiguous; otherwise origin remains unknown.

### Rules: Mute, Block Cookies & Block Domains
Take action directly from a cookie's details:
- **Mute** a domain to silence its alerts and exclude it from the active feed.
- **Block This Cookie** to remove one exact cookie and automatically remove future recreations matching its name, domain, path, store, first-party domain and partition key. Other cookies from the same domain are unaffected.
- **Block Domain** to immediately purge the domain's cookies and prevent new ones from being set — per browser container/identity.
- Manage and remove individual-cookie rules under **Rules → Blocked Cookies**. Cookie values are never stored in block rules. Private-browsing cookie rules use `storage.session` and are not persisted to disk.

Individual-cookie blocking is post-storage enforcement: Firefox does not expose an extension API to reject a cookie before it enters the cookie store. CookieTrace removes a matching cookie immediately after Firefox reports the change.

### Circuit Breaker Protection
Detects domains firing more than 50 `cookies.onChanged` events per second and suspends processing for that domain for 10 seconds. Prevents the service worker from being flooded with storage I/O and keeps the activity feed readable.

### Local History & Export
Retains a rotating log of the last 5,000 cookie events for audit, with one-click export for your own records. Cookie values are never included in the event history export.

### Multi-Container & Incognito Aware
Rules and history respect Firefox's contextual containers. Private window monitoring is opt-in and operates strictly **RAM-only** — nothing from a private session is ever persisted.

### Theming
Auto, Light, and Dark themes that follow your system preference or your choice.

## Installation

### From the Firefox Add-ons store (recommended)
Install the signed, reviewed build directly from [addons.mozilla.org](https://addons.mozilla.org/en-US/firefox/addon/cookieguard/).

### Manual / Development build
1. Clone this repository:
   ```sh
   git clone git clone https://github.com/its-cob/CookieTrace.git
   ```
2. Open Firefox and navigate to `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on** and select `src/manifest.json`. CookieTrace will appear in your toolbar for the duration of the session.
4. Open the popup and select **Manage** to open the full cookie inventory and editor in a tab.

## How It Works

CookieTrace runs as a Manifest V3 background service worker that listens to `cookies.onChanged` events. Each event is:

1. **Classified** by [`classifier.js`](src/background/classifier.js) using cookie-name heuristics and partition state. The cookie-change event does not provide enough context to establish which top-level page caused the change.
2. **Deduplicated & hashed** (SHA-256) to keep the UI efficient without storing redundant entries.
3. **Persisted** to `browser.storage.local` in batches (via `alarms`) to reduce I/O call frequency.
4. **Surfaced** in the popup's **Active**, **History**, and **Rules** tabs, with optional desktop notifications for high-risk events.

If you choose to mute or block a domain, that decision is enforced live — blocked domains have their cookies removed and re-blocked on arrival, even while the circuit breaker is active.

## Privacy & Architecture

CookieTrace is built on a **Local-Only** philosophy. It does not collect telemetry, analytics, or user data — see the full [Privacy Policy](PRIVACY.md).

### Data Handling

* **Storage:** All data is persisted exclusively in `browser.storage.local` / `browser.storage.session`. No external servers are used.
* **Identity Hashing:** Cookie identities are hashed (SHA-256, truncated to 128 bits) locally to deduplicate events across the active feed and history.
* **Sanitization:** Cookie names and metadata are displayed using text-only DOM APIs. Cookie values are not stored in the activity history or used for classification. The management editor masks cookie values by default.
* **Incognito:** Private window data, when enabled, is held in `storage.session` only and is never written to disk.

## Permissions Rationale

| Permission | Why CookieTrace needs it |
| --- | --- |
| `cookies` | Monitor `onChanged` events and read cookie attributes for classification, muting, and blocking. |
| `storage` | Persist user settings, mute/block rules, and the local history log. |
| `tabs` | Open the onboarding/setup page on first install and the cookie manager tab. |
| `notifications` | Alert you to high-risk tracking events in real time. |
| `alarms` | Batch storage writes to reduce I/O call frequency. |
| `webRequest` | Observe Set-Cookie response headers and correlate cookie changes with the page context that received them. Header values are parsed transiently; raw values are not retained. |
| `webNavigation` | Track top-level tab navigations so response events can be associated with the active page when frame metadata is incomplete. |
| `host_permissions` (`<all_urls>`) | Required to detect and act on cookies across all domains you visit. |

## Contributing

Issues and pull requests are welcome. If you're proposing a new heuristic, classification rule, or feature, please open an issue first to discuss the approach — especially anything that touches the privacy model.

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for details.


## Individual cookie blocking (1.3.0)

You can block one exact cookie from its detail panel. CookieTrace stores only the cookie identity metadata (name, domain, path, store, first-party domain and partition key), never its value. It removes the current cookie and removes matching future recreations after Firefox reports them. Manage individual rules in Rules → Blocked Cookies. This is post-storage enforcement: Firefox does not expose an API for an extension to reject a cookie before it is stored.


## 1.3.3 — Request-correlated origin context

CookieTrace now observes Set-Cookie response headers and correlates cookie-change events with a recent matching response and its top-level page context. This can identify the page being visited when a cookie was set even though Firefox's cookies.onChanged event does not itself include that page. Correlation is limited to unambiguous matches within an eight-second window; otherwise the context remains unknown. Raw Set-Cookie header values and cookie values are not retained by this feature. This association does not prove which script initiated the request or that the site operator authored the cookie.
