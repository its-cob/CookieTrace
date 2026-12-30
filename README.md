<p align="center">
  <img src="https://raw.githubusercontent.com/its-cob/CookieTrace/main/assets/icons/icon128.png" alt="CookieTrace logo" width="128">
</p>

<h1 align="center">CookieTrace</h1>

Maintained by **COB**. CookieTrace is based on the MIT-licensed CookieGuard project by TheJaydenProject. The original copyright and licence notices are retained in [`LICENSE`](LICENSE).

[![Firefox Add-on](https://img.shields.io/amo/v/cookietrace?label=Firefox%20Add-on)](https://addons.mozilla.org/en-GB/firefox/addon/cookietrace/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-orange.svg)](manifest.json)
[![Privacy policy](https://img.shields.io/badge/Privacy-Policy-informational.svg)](PRIVACY.md)

**Cookie activity monitoring, risk classification and local cookie management for Firefox.**

CookieTrace provides visibility into cookie activity and gives you tools to inspect and manage cookies, domains and blocking rules. Processing and stored history remain local to your browser; CookieTrace does not send this information to a remote service.

[**Install CookieTrace from Firefox Add-ons**](https://addons.mozilla.org/en-GB/firefox/addon/cookietrace/)

---

## Contents

- [Features](#features)
- [Installation](#installation)
- [How it works](#how-it-works)
- [Privacy and data handling](#privacy-and-data-handling)
- [Permissions](#permissions)
- [Contributing](#contributing)
- [Licence](#licence)

## Features

### Cookie inventory and management

- View cookies available to the current Firefox profile.
- Search cookies and filter the inventory by Firefox store/container.
- Inspect cookie attributes and origin-context information when available.
- Add, edit and delete individual cookies.

### Live cookie activity

CookieTrace listens for Firefox cookie-change events and displays activity in its Active and History views. The history retains up to 5,000 events. Cookie values are not included in the activity history.

### Risk classification

Cookies receive a High, Medium or Low heuristic risk classification. The classifier uses cookie names, third-party context when it can be established, and partitioning status. It does not inspect cookie values. A risk label is an indicator for investigation, not a definitive judgement about a cookie's purpose.

### Origin-context correlation

Firefox's cookie-change event does not identify the top-level page responsible for a cookie change. CookieTrace therefore observes Set-Cookie response headers and correlates recent matching responses with cookie-change events. It reports a page context only when the match is unambiguous; otherwise the origin remains unknown. This correlation does not establish which script initiated a request or prove that the site operator authored the cookie.

### Cookie and domain rules

- **Mute a domain** to suppress its alerts and exclude it from the Active list.
- **Block an individual cookie** to remove that cookie and remove matching future recreations. The rule matches its cookie identity, not its value; other cookies from the same domain are unaffected.
- **Block a domain** to remove its cookies and remove them again if they are recreated. Domain rules are scoped to the relevant Firefox store/container.
- Review and remove rules in the Rules view.

Cookie blocking is post-storage enforcement: Firefox does not provide CookieTrace with an API to reject a cookie before it enters the cookie store. CookieTrace responds to Firefox's cookie-change event and removes a matching cookie afterwards.

### Circuit breaker

CookieTrace detects domains generating more than 50 cookie-change events per second and temporarily suspends processing for that domain for 10 seconds. This is intended to limit excessive event processing.

### Export and appearance

- Export available local activity data for your own records.
- Choose Auto, Light or Dark appearance.
- Enable or disable notifications and private-window monitoring in Settings.

## Installation

### From Firefox Add-ons

Install the signed version from the [CookieTrace listing on Mozilla Add-ons](https://addons.mozilla.org/en-GB/firefox/addon/cookietrace/).

### Temporary installation for testing

1. Download the repository using **Code → Download ZIP**, then extract it, or clone it:
   ```sh
   git clone https://github.com/its-cob/CookieTrace.git
   ```
2. In Firefox, open `about:debugging#/runtime/this-firefox`.
3. Select **Load Temporary Add-on…**.
4. Open the extracted CookieTrace folder and select the **root-level `manifest.json`** file (not a manifest inside a `src` folder).
5. The add-on will remain installed until Firefox is closed or the temporary add-on is removed.

## How it works

CookieTrace uses a Manifest V3 background service worker. It listens for cookie changes through Firefox's `cookies` API, classifies cookie metadata, updates the activity views and stores history locally. It also observes response headers to attempt the origin-context correlation described above.

The main implementation files include:

- [Background service worker](background/service-worker.js)
- [Cookie risk classifier](background/classifier.js)
- [Local storage manager](background/storage.js)
- [Cookie manager interface](manager/manager.html)

## Privacy and data handling

CookieTrace is designed to operate locally. It does not include analytics or telemetry, and it does not send cookie activity, cookie values, settings or rules to a CookieTrace server.

- **Activity history:** Stored locally in Firefox storage. Cookie values are not recorded in the history.
- **Settings and domain rules:** Stored locally in `browser.storage.local`.
- **Individual-cookie rules:** Store cookie identity metadata, not cookie values. Rules created for private-window cookies use `browser.storage.session`.
- **Origin-context correlation:** Set-Cookie response headers are parsed transiently to obtain cookie identity attributes. Raw header values are not retained by the correlation feature.
- **Private windows:** Monitoring is opt-in. Private-window history events are not added to the persistent activity history.

See the [Privacy Policy](PRIVACY.md) for further details.

## Permissions

| Permission | Purpose |
| --- | --- |
| `cookies` | Observe cookie changes, read cookie attributes, and manage cookies when you use CookieTrace's controls. |
| `storage` | Store settings, rules and local activity history. |
| `tabs` | Open the cookie manager and extension pages in tabs. |
| `notifications` | Display optional alerts for high-risk cookie activity. |
| `alarms` | Schedule batched storage writes. |
| `webRequest` | Observe response headers for Set-Cookie correlation. |
| `webNavigation` | Track top-level navigation context used in that correlation. |
| `<all_urls>` host permission | Allow cookie monitoring and response-header observation across the sites you visit. |

## Contributing

Issues and pull requests are welcome. For substantial changes to classification, cookie handling or the privacy model, please open an issue to discuss the proposal first.

## Licence

CookieTrace is distributed under the MIT Licence. See [`LICENSE`](LICENSE). The original CookieGuard copyright and licence notices are retained in that file.
