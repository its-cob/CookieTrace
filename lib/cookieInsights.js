// Local cookie knowledge is imported from the bundled database. Entries with
// no source metadata are legacy matches awaiting research and must be labelled provisional.
import { COOKIE_DICTIONARY, PATTERN_DICTIONARY, TRACKER_PATTERNS } from '../data/cookieDatabase.js';

function inferBreakageImpact(lowerName, isThirdParty) {
  if (/session|auth|token|login|csrf|xsrf|jwt/.test(lowerName)) return 'critical';
  if (/cart|checkout|order|payment|basket/.test(lowerName)) return 'high';
  if (/pref|consent|lang|locale|theme|currency|region/.test(lowerName)) return 'medium';
  if (isThirdParty) return 'low';
  return 'medium';
}

// Returns { displayName, owner, category, purpose, privacyThreat, breakageImpact }.
// displayName/owner are null when the cookie isn't in the dictionary, so the UI
// can fall back to the raw cookie name.
export function getCookieInsights(cookie) {
  const name = cookie.name || '';

  const dictEntry = COOKIE_DICTIONARY[name]
    || PATTERN_DICTIONARY.find(entry => entry.pattern.test(name));

  if (dictEntry) {
    return {
      displayName: dictEntry.displayName,
      owner: dictEntry.owner,
      category: dictEntry.category,
      purpose: dictEntry.purpose,
      privacyThreat: dictEntry.privacyThreat,
      breakageImpact: dictEntry.breakageImpact,
      confidence: dictEntry.confidence || 'likely',
      sources: dictEntry.sources || [],
      lastReviewed: dictEntry.lastReviewed || null,
    };
  }

  const lower = name.toLowerCase();
  const isTrackerLike = TRACKER_PATTERNS.some(pattern => pattern.test(lower));

  let category;
  let purpose;
  let privacyThreat;

  if (isTrackerLike) {
    category = 'Suspected Identity/Tracker';
    purpose = "This cookie's name suggests it may assign a unique identifier for tracking, analytics, or attribution, though its specific function could not be verified.";
    privacyThreat = cookie.riskLevel === 'high' ? 'high' : 'medium';
  } else if (cookie.isThirdParty === true) {
    category = 'Third-Party / Embedded Content';
    purpose = cookie.originContext?.topLevelUrl
      ? `A Set-Cookie response from ${cookie.originContext.responseHost} was correlated with a visit to ${new URL(cookie.originContext.topLevelUrl).hostname}. The cookie was set in a cross-site context.`
      : 'Set by a resource whose site differs from the active top-level site, based on correlated response context.';
    privacyThreat = cookie.riskLevel || 'medium';
  } else if (cookie.isThirdParty === false) {
    category = 'First-Party / Site Functionality';
    purpose = cookie.originContext?.topLevelUrl
      ? `A Set-Cookie response was correlated with a visit to ${new URL(cookie.originContext.topLevelUrl).hostname}; the cookie is same-site in that context.`
      : "Set in a same-site context. Its specific purpose could not be automatically determined — review the technical flags below for more context.";
    privacyThreat = cookie.riskLevel || 'low';
  } else {
    category = 'Origin Context Unknown';
    purpose = 'The cookie-change event does not identify the top-level page that caused it, so first-party versus third-party status cannot be established reliably.';
    privacyThreat = cookie.riskLevel || 'medium';
  }

  return {
    displayName: null,
    owner: null,
    category,
    purpose,
    privacyThreat,
    breakageImpact: inferBreakageImpact(lower, cookie.isThirdParty),
    confidence: isTrackerLike ? 'likely' : 'unidentified',
    sources: [],
    lastReviewed: null,
  };
}

const PRIVACY_THREAT_MEANING = {
  low: 'This cookie does not track your personal identity, browsing history, or ad preferences across the web.',
  medium: 'This cookie may be used to analyze your behavior on this site or link your activity across browsing sessions.',
  high: 'This cookie is likely used to track your identity or behavior across multiple websites for advertising or profiling.',
};

const BREAKAGE_IMPACT_MEANING = {
  low: 'Deleting or blocking this cookie is unlikely to affect your experience on this site.',
  medium: 'Deleting or blocking this cookie may reset preferences or break minor features on this site.',
  high: 'Deleting or blocking this cookie will likely interrupt your session, cart, or in-progress activity.',
  critical: 'Deleting or blocking this cookie will directly break the site. Expect endless CAPTCHAs or immediate access denial.',
};

// Plain-language explanation shared by the Active and Manage interfaces.
// Identification is based on cookie-name patterns; it does not prove which
// component on a site created the cookie or reveal the cookie's stored value.
export function getPlainLanguageExplanation(cookie) {
  const insights = getCookieInsights(cookie);
  const known = Boolean(insights.displayName);
  const name = cookie.name || '(unnamed cookie)';

  if (name === '__cf_bm') {
    return {
      title: 'Cloudflare Bot Management',
      purpose: 'Helps protect websites from automated traffic. Cloudflare uses it as part of its bot-detection system to help distinguish ordinary visitors from bots.',
      data: "The cookie contains a protected value used by Cloudflare’s bot-management service. Its exact contents cannot be read from the cookie name alone.",
      tracking: 'Primarily a security cookie, not an advertising cookie. Its presence alone does not establish that the cookie is being used for cross-site advertising tracking.',
      confidence: 'Verified identification from Cloudflare documentation. The actual use depends on how the website has configured Cloudflare.',
      confidenceLevel: insights.confidence || 'verified',
      sources: insights.sources || [],
    };
  }

  if (known) {
    const category = insights.category || 'Website functionality';
    let tracking;
    if (/Advertising|Tracking/i.test(category)) {
      tracking = 'This cookie is associated with advertising, measurement or tracking. Its presence may allow activity to be linked across visits or websites, depending on the service and configuration.';
    } else if (/Analytics/i.test(category)) {
      tracking = 'This cookie is associated with website analytics. It may help measure visits or interactions. The extent of any cross-site tracking depends on the service and configuration.';
    } else if (/Security|Fraud/i.test(category)) {
      tracking = 'Its recognised purpose is security or fraud prevention rather than advertising. That does not mean the service processes no information about your browser or requests.';
    } else {
      tracking = 'Its recognised purpose is not advertising. The cookie name alone cannot establish whether the wider service performs any additional tracking.';
    }
    return {
      title: insights.displayName,
      purpose: insights.purpose,
      data: 'The cookie stores a value used by the service. The exact information encoded in that value cannot be determined from the cookie name and browser attributes alone.',
      tracking,
      confidence: insights.sources?.length
        ? (insights.confidence === 'verified'
          ? 'Verified identification from the cited documentation. The actual implementation may still vary by website configuration.'
          : 'Likely identification based on the available reference. The exact implementation on this website has not been independently established.')
        : 'Provisional match from CookieTrace’s original bundled dictionary. Supporting source research has not yet been completed.',
      confidenceLevel: insights.confidence || 'likely',
      sources: insights.sources || [],
      lastReviewed: insights.lastReviewed || null,
    };
  }

  let purpose;
  let data;
  let tracking;
  let confidence;
  if (cookie.isThirdParty === true) {
    purpose = 'This cookie was associated with a request from a different site while another website was being visited. That tells us about its context, but not its exact job.';
    data = 'The contents and information represented by the cookie value are unknown.';
    tracking = 'Third-party context can create tracking opportunities, but it does not by itself prove that this cookie is used to track you.';
    confidence = 'Origin context is classified as cross-site; the cookie purpose itself is unknown.';
  } else if (cookie.isThirdParty === false) {
    purpose = 'This cookie is associated with the website being visited. It may support site features, remember settings or serve another purpose; its exact job has not been identified.';
    data = 'The contents and information represented by the cookie value are unknown.';
    tracking = 'A first-party cookie can still be used for analytics or tracking. Its purpose cannot be determined from the available information.';
    confidence = 'Same-site context is identified; the cookie purpose itself is unknown.';
  } else {
    purpose = 'CookieTrace has not been able to identify what this cookie does. The name and available browser information are not enough to establish its purpose reliably.';
    data = 'Unknown. CookieTrace does not inspect or decode the value to guess what personal information it might contain.';
    tracking = 'Unknown. There is not enough evidence to classify it as advertising, analytics, security or essential functionality.';
    confidence = 'Unidentified. No reliable purpose match or origin classification is available.';
  }
  return {
    title: name,
    purpose,
    data,
    tracking,
    confidence,
    confidenceLevel: insights.confidence || 'unidentified',
    sources: insights.sources || [],
    lastReviewed: insights.lastReviewed || null,
  };
}

export function getPrivacyThreatMeaning(level) {
  return PRIVACY_THREAT_MEANING[level] || PRIVACY_THREAT_MEANING.medium;
}

export function getBreakageImpactMeaning(level) {
  return BREAKAGE_IMPACT_MEANING[level] || BREAKAGE_IMPACT_MEANING.medium;
}

// Decodes the raw boolean/enum security flags into user-facing status indicators:
// { level: 'safe'|'info'|'warning'|'critical', label, implication }
export function decodeFlags(cookie) {
  const flags = [];

  if (!cookie.secure && !cookie.httpOnly) {
    flags.push({
      level: 'critical',
      label: 'Critical Transport Risk',
      implication: 'This cookie is both unencrypted and accessible to JavaScript — the most exposed combination possible. It can be stolen via network interception or a Cross-Site Scripting (XSS) attack.',
    });
  }

  if (cookie.httpOnly) {
    flags.push({
      level: 'safe',
      label: 'Script-Protected',
      implication: 'Malicious JavaScript running on this page cannot read or steal this cookie. Safe from standard Cross-Site Scripting (XSS) data leaks.',
    });
  } else {
    flags.push({
      level: 'warning',
      label: 'Script-Accessible',
      implication: 'This cookie can be read by JavaScript on the page, including any malicious scripts injected via XSS.',
    });
  }

  if (cookie.secure) {
    flags.push({
      level: 'safe',
      label: 'Encrypted Transit',
      implication: 'This cookie is only sent over HTTPS connections, protecting it from interception on insecure networks.',
    });
  } else {
    flags.push({
      level: 'warning',
      label: 'Insecure Transmission',
      implication: 'This cookie can be sent over unencrypted HTTP connections. Highly vulnerable to interception if you are using unencrypted public Wi-Fi networks.',
    });
  }

  const sameSite = (cookie.sameSite || '').toLowerCase();
  if (sameSite === 'strict') {
    flags.push({
      level: 'safe',
      label: 'Strict Cross-Site Policy',
      implication: 'Never sent on cross-site requests, providing strong protection against cross-site request forgery (CSRF).',
    });
  } else if (sameSite === 'lax') {
    flags.push({
      level: 'info',
      label: 'Lax Cross-Site Policy',
      implication: 'Sent on top-level navigations from other sites but blocked in most embedded cross-site contexts — a reasonable default.',
    });
  } else if (sameSite === 'no_restriction' || sameSite === 'none') {
    flags.push({
      level: 'warning',
      label: 'Unrestricted Cross-Site',
      implication: 'Explicitly allowed on all cross-site requests, including embedded iframes. Required for some integrations but increases tracking surface.',
    });
  } else {
    flags.push({
      level: 'warning',
      label: 'Cross-Site Vulnerable',
      implication: 'The domain has not specified a cross-site policy. Depending on your browser, this cookie may leak during cross-site navigations.',
    });
  }

  if (cookie.isPartitioned) {
    flags.push({
      level: 'safe',
      label: 'Storage-Isolated',
      implication: 'This cookie is isolated to this top-level site (CHIPS), preventing it from being used to track you across different websites even when embedded.',
    });
  } else {
    flags.push({
      level: 'info',
      label: 'Shared Context',
      implication: 'This cookie is tied to a global browser profile context rather than isolated strictly to this specific top-level domain.',
    });
  }

  if (cookie.isThirdParty) {
    flags.push({
      level: 'warning',
      label: 'Cross-Site Origin',
      implication: "Set by an embedded resource (iframe or script) from a different domain than the one you're visiting — a common tracking pattern.",
    });
  } else if (cookie.isThirdParty === false) {
    flags.push({
      level: 'safe',
      label: 'First-Party Origin',
      implication: 'Set directly by the site you intended to visit, not injected by an embedded external iframe or cross-site tracker.',
    });
  } else {
    flags.push({
      level: 'info',
      label: 'Origin Context Unknown',
      implication: 'No unambiguous matching Set-Cookie response was available to associate this cookie change with a top-level page. The cookie-change event itself does not include that page context.',
    });
  }
  if (cookie.originContext?.topLevelUrl) {
    let pageHost = cookie.originContext.topLevelUrl;
    try { pageHost = new URL(pageHost).hostname; } catch (_) {}
    flags.push({
      level: 'info',
      label: 'Observed During Visit',
      implication: `Correlated with a Set-Cookie response from ${cookie.originContext.responseHost} while ${pageHost} was the top-level page. This is a request-context association, not proof of which script initiated the request.`,
    });
  }

  return flags;
}

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const YEAR = 365 * DAY;

function formatDuration(ms) {
  if (ms < HOUR) {
    const minutes = Math.max(1, Math.round(ms / MINUTE));
    return `${minutes} minute${minutes === 1 ? '' : 's'}`;
  }
  if (ms < DAY) {
    const hours = Math.round(ms / HOUR);
    return `${hours} hour${hours === 1 ? '' : 's'}`;
  }
  if (ms < YEAR) {
    const days = Math.round(ms / DAY);
    return `${days} day${days === 1 ? '' : 's'}`;
  }
  const years = Math.round((ms / YEAR) * 10) / 10;
  return `${years} year${years === 1 ? '' : 's'}`;
}

export function getLifespanText(cookie) {
  if (cookie.session) {
    return 'Session cookie (expires when the browser closes)';
  }
  if (!cookie.expirationDate) {
    return 'Persistent (expiration unknown)';
  }
  const msRemaining = cookie.expirationDate * 1000 - Date.now();
  if (msRemaining <= 0) {
    return 'Persistent (already expired, awaiting cleanup)';
  }
  return `Persistent (expires in ${formatDuration(msRemaining)})`;
}

export function getChurnText(changeCount) {
  if (!changeCount || changeCount <= 1) {
    return 'Stable (set once)';
  }
  if (changeCount < 10) {
    return `Modified ${changeCount} times`;
  }
  return `Modified ${changeCount} times — active behavior logging occurring`;
}

export function getDeleteWarning(insights) {
  switch (insights.breakageImpact) {
    case 'critical':
      return 'One-time deletion will instantly force this site to re-verify your browser or session on your next request — expect a logout, a new CAPTCHA, or a bot check.';
    case 'high':
      return 'Deleting this cookie will likely interrupt your current session, cart, or in-progress transaction.';
    case 'medium':
      return 'Deleting this cookie may reset saved preferences or settings on this site.';
    default:
      return 'Deleting this cookie is unlikely to affect your browsing experience.';
  }
}

export function getBlockWarning(insights, domain) {
  switch (insights.breakageImpact) {
    case 'critical':
      return `Danger: continuously dropping this cookie will likely block you from accessing ${domain} until it is unblocked.`;
    case 'high':
      return `Blocking ${domain} will likely interrupt logins, carts, or in-progress transactions on this site.`;
    case 'medium':
      return `Blocking ${domain} may reset saved preferences or break some features on this site.`;
    default:
      return `Blocking ${domain} is unlikely to break this site's core functionality.`;
  }
}
