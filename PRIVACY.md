# Privacy Policy for CookieTrace

**Effective date:** 26 December 2026

CookieTrace is a Firefox extension for monitoring, inspecting and managing browser cookies. It is designed to process cookie activity locally in the browser.

## Data collection and transmission

CookieTrace does not collect or transmit user data to a CookieTrace server. The extension does not include analytics or telemetry.

Cookie information, activity history, settings and rules are processed locally using Firefox's extension APIs. CookieTrace does not share this information with third parties.

## Information used by the extension

To provide its features, CookieTrace accesses cookie information available through Firefox's `cookies` API. This includes cookie names, domains, paths, store/container identifiers, partition information and other cookie attributes.

CookieTrace also observes HTTP response headers to correlate Set-Cookie responses with subsequent cookie-change events. Header values are parsed transiently to identify cookie names and relevant attributes. Raw Set-Cookie header values are not retained by this correlation feature.

Cookie values are not included in the activity history or used by the risk classifier. The cookie manager displays and edits cookie values when you explicitly use its management controls.

## Local storage

CookieTrace uses Firefox extension storage:

- **`storage.local`:** Stores settings, muted and blocked domain rules, individual-cookie rules for normal browsing, and the activity history.
- **`storage.session`:** Stores session-scoped state, including individual-cookie rules created for private browsing.

The activity history retains up to 5,000 events. Cookie values are not included in history records.

## Private browsing

Monitoring in private windows is disabled by default and can be enabled in Settings. Private-window cookie events are not added to the persistent activity history. Individual-cookie rules created for private browsing are held in `storage.session`, rather than `storage.local`.

## Your controls

You can manage CookieTrace's locally stored information through the extension:

- **Clear History** deletes the activity history. It does not clear your settings, muted domains, blocked domains or individual-cookie rules.
- You can remove individual rules from the Rules view.
- You can change monitoring, notification and appearance settings.
- The export feature lets you export the available activity and configuration data for your own records. Exporting is an action you initiate.

You can also remove CookieTrace through Firefox's Add-ons Manager. Removing the extension removes its extension data according to Firefox's extension-data handling.

## Open source

CookieTrace's source code is available at [github.com/its-cob/CookieTrace](https://github.com/its-cob/CookieTrace), so its implementation can be inspected.

## Contact

For questions or to report a privacy concern, please open an issue in the [CookieTrace GitHub repository](https://github.com/its-cob/CookieTrace/issues).
