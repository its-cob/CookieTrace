// CookieTrace local cookie knowledge database.
// All entries are bundled with the extension; no runtime lookups are performed.
// Existing entries are migrated from the original local dictionary. Source
// verification and confidence metadata will be added as each entry is reviewed.

export const COOKIE_DICTIONARY = {
  'ak_bmsc': {
    displayName: 'Akamai Bot Mitigation Token',
    owner: 'Akamai Technologies',
    category: 'Security & Bot Mitigation',
    purpose: 'Ensures your browser is human to prevent automated bot attacks and malicious scraping.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
  },
  '_abck': {
    displayName: 'Akamai Bot Manager Token',
    owner: 'Akamai Technologies',
    category: 'Security & Bot Mitigation',
    purpose: 'Collects signals about your browser and device to distinguish humans from automated bots.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
  },
  'bm_sz': {
    displayName: 'Akamai Bot Manager Session',
    owner: 'Akamai Technologies',
    category: 'Security & Bot Mitigation',
    purpose: 'Tracks a short-lived session used by Akamai bot detection to evaluate request patterns.',
    privacyThreat: 'low',
    breakageImpact: 'high',
  },
  '__cf_bm': {
    displayName: 'Cloudflare Bot Management',
    owner: 'Cloudflare, Inc.',
    category: 'Security & Bot Mitigation',
    purpose: 'Distinguishes legitimate visitors from bots and automated traffic to protect the site from abuse.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
    confidence: 'verified',
    sources: [{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'cf_clearance': {
    displayName: 'Cloudflare Challenge Clearance',
    owner: 'Cloudflare, Inc.',
    category: 'Security & Bot Mitigation',
    purpose: 'Records that you have already passed a Cloudflare security check, such as a CAPTCHA or JS challenge.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
    confidence: 'verified',
    sources: [{"name":"Cloudflare clearance documentation","url":"https://developers.cloudflare.com/cloudflare-challenges/concepts/clearance/","type":"official"},{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '__cflb': {
    displayName: 'Cloudflare Load Balancer',
    owner: 'Cloudflare, Inc.',
    category: 'Site Infrastructure',
    purpose: 'Routes your requests to a consistent backend server for session continuity.',
    privacyThreat: 'low',
    breakageImpact: 'medium',
    confidence: 'verified',
    sources: [{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '_ga': {
    displayName: 'Google Analytics Client ID',
    owner: 'Google LLC',
    category: 'Analytics & Tracking',
    purpose: 'Assigns a randomly generated ID to distinguish you from other visitors for site usage statistics.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Google Analytics 4 cookie usage","url":"https://support.google.com/analytics/answer/11397207?hl=en","type":"official"},{"name":"How Google uses cookies","url":"https://policies.google.com/technologies/cookies?hl=en-GB","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '_gid': {
    displayName: 'Google Analytics Session ID',
    owner: 'Google LLC',
    category: 'Analytics & Tracking',
    purpose: 'Distinguishes unique users for a 24-hour window to compile aggregate usage statistics.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'likely',
    sources: [{"name":"UK Government cookie details","url":"https://changestoukcompanylaw.campaign.gov.uk/cookie-details/","type":"public-sector"}],
    lastReviewed: '2026-12-31',
  },
  '_gat': {
    displayName: 'Google Analytics Throttle',
    owner: 'Google LLC',
    category: 'Analytics & Tracking',
    purpose: 'Used to throttle the rate of requests sent to Google Analytics.',
    privacyThreat: 'low',
    breakageImpact: 'low',
    confidence: 'likely',
    sources: [{"name":"UK Government cookie details","url":"https://changestoukcompanylaw.campaign.gov.uk/cookie-details/","type":"public-sector"}],
    lastReviewed: '2026-12-31',
  },
  '_gcl_au': {
    displayName: 'Google Ads Conversion Linker',
    owner: 'Google LLC',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Stores and links ad click information to conversions for Google Ads campaign measurement.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Google Tag Manager: Conversion linker","url":"https://support.google.com/tagmanager/answer/7549390","type":"official"}],
    lastReviewed: '2026-12-31',
    confidence: 'verified',
    sources: [{"name":"Google Tag Manager: Conversion linker","url":"https://support.google.com/tagmanager/answer/7549390","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'NID': {
    displayName: 'Google Personalization Identifier',
    owner: 'Google LLC',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Remembers your preferences and personalizes ads across Google services.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"How Google uses cookies","url":"https://policies.google.com/technologies/cookies?hl=en-GB","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '1P_JAR': {
    displayName: 'Google Ad Personalization',
    owner: 'Google LLC',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Carries information about your visits to Google-owned sites for ad targeting and measurement.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  'IDE': {
    displayName: 'DoubleClick Advertising ID',
    owner: 'Google LLC (DoubleClick)',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Registers and reports your actions across sites for ad targeting and frequency capping.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"How Google uses cookies","url":"https://policies.google.com/technologies/cookies?hl=en-GB","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'test_cookie': {
    displayName: 'DoubleClick Cookie Support Check',
    owner: 'Google LLC (DoubleClick)',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'A short-lived cookie used to check whether your browser supports cookies at all.',
    privacyThreat: 'low',
    breakageImpact: 'low',
  },
  '_fbp': {
    displayName: 'Meta Pixel Browser ID',
    owner: 'Meta Platforms, Inc.',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Identifies your browser to Meta (Facebook/Instagram) for ad delivery and measurement across sites.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'likely',
    sources: [{"name":"Meta Pixel documentation","url":"https://developers.facebook.com/docs/meta-pixel/","type":"official"},{"name":"UK Government cookie details","url":"https://changestoukcompanylaw.campaign.gov.uk/cookie-details/","type":"public-sector"}],
    lastReviewed: '2026-12-31',
  },
  '_fbc': {
    displayName: 'Meta Click ID',
    owner: 'Meta Platforms, Inc.',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Stores information about ad clicks that referred you to this site for conversion attribution.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'likely',
    sources: [{"name":"Meta Pixel documentation","url":"https://developers.facebook.com/docs/meta-pixel/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '_uetsid': {
    displayName: 'Microsoft Advertising Session ID',
    owner: 'Microsoft Corporation',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Tracks your session for Microsoft (Bing) Ads conversion tracking and retargeting.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  '_uetvid': {
    displayName: 'Microsoft Advertising Visitor ID',
    owner: 'Microsoft Corporation',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Identifies your browser across visits for Microsoft (Bing) Ads retargeting.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  '_clck': {
    displayName: 'Microsoft Clarity User ID',
    owner: 'Microsoft Corporation',
    category: 'Analytics & Tracking',
    purpose: 'Persists a unique user ID for Microsoft Clarity session-recording analytics.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '_clsk': {
    displayName: 'Microsoft Clarity Session ID',
    owner: 'Microsoft Corporation',
    category: 'Analytics & Tracking',
    purpose: 'Connects multiple page views into a single Microsoft Clarity session recording.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'lidc': {
    displayName: 'LinkedIn Routing Identifier',
    owner: 'LinkedIn Corporation',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Used for routing and load-balancing requests, also linked to ad targeting on LinkedIn.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
  },
  'bcookie': {
    displayName: 'LinkedIn Browser ID',
    owner: 'LinkedIn Corporation',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'A persistent identifier used by LinkedIn to recognize your browser across visits.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  '_pin_unauth': {
    displayName: 'Pinterest Unauthenticated Visitor ID',
    owner: 'Pinterest, Inc.',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Identifies visitors who are not logged in to Pinterest for ad measurement.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  'JSESSIONID': {
    displayName: 'Java Session Identifier',
    owner: null,
    category: 'Authentication & Session',
    purpose: 'Maintains your logged-in session and server-side state for Java-based web applications.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
  },
  'PHPSESSID': {
    displayName: 'PHP Session Identifier',
    owner: null,
    category: 'Authentication & Session',
    purpose: 'Maintains your logged-in session and server-side state for PHP-based web applications.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
  },
  'connect.sid': {
    displayName: 'Express.js Session Identifier',
    owner: null,
    category: 'Authentication & Session',
    purpose: 'Maintains your logged-in session and server-side state for Node.js (Express) applications.',
    privacyThreat: 'low',
    breakageImpact: 'critical',
  },
  'OptanonConsent': {
    displayName: 'OneTrust Consent Record',
    owner: 'OneTrust LLC',
    category: 'Consent Management',
    purpose: 'Records your cookie consent choices so the consent banner does not reappear on every visit.',
    privacyThreat: 'low',
    breakageImpact: 'medium',
  },
  'OptanonAlertBoxClosed': {
    displayName: 'OneTrust Banner Dismissal',
    owner: 'OneTrust LLC',
    category: 'Consent Management',
    purpose: 'Remembers that you closed the cookie consent banner.',
    privacyThreat: 'low',
    breakageImpact: 'medium',
  },
  '__stripe_mid': {
    displayName: 'Stripe Fraud Prevention ID',
    owner: 'Stripe, Inc.',
    category: 'Fraud Prevention',
    purpose: 'Helps Stripe detect fraudulent payment activity by recognizing your browser across sessions.',
    privacyThreat: 'low',
    breakageImpact: 'high',
  },
  '__stripe_sid': {
    displayName: 'Stripe Fraud Prevention Session',
    owner: 'Stripe, Inc.',
    category: 'Fraud Prevention',
    purpose: 'Short-lived identifier used by Stripe to detect fraudulent payment activity during checkout.',
    privacyThreat: 'low',
    breakageImpact: 'high',
  },

  'CLID': {
    displayName: 'Microsoft Clarity Visitor Identifier',
    owner: 'Microsoft Corporation',
    category: 'Analytics & Session Recording',
    purpose: 'Identifies the first time Clarity encountered a visitor on any site using Clarity.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'ANONCHK': {
    displayName: 'Microsoft Advertising Transfer Status',
    owner: 'Microsoft Corporation',
    category: 'Advertising Infrastructure',
    purpose: 'Indicates whether the MUID identifier is transferred to ANID. Microsoft states Clarity does not use ANID and this cookie is therefore always set to 0 in that context.',
    privacyThreat: 'low',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'MR': {
    displayName: 'Microsoft Identifier Refresh Flag',
    owner: 'Microsoft Corporation',
    category: 'Advertising & Analytics Infrastructure',
    purpose: 'Indicates whether the Microsoft MUID identifier should be refreshed.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'MUID': {
    displayName: 'Microsoft Browser Identifier',
    owner: 'Microsoft Corporation',
    category: 'Advertising & Analytics',
    purpose: 'Identifies unique web browsers visiting Microsoft sites. Microsoft documents uses including advertising, site analytics and operational purposes.',
    privacyThreat: 'high',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'SM': {
    displayName: 'Microsoft MUID Synchronisation',
    owner: 'Microsoft Corporation',
    category: 'Advertising & Analytics Infrastructure',
    purpose: 'Synchronises the MUID identifier across Microsoft domains.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Microsoft Clarity cookie list","url":"https://learn.microsoft.com/en-us/clarity/cookie-list","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  '_cfuvid': {
    displayName: 'Cloudflare Rate Limiting Visitor Identifier',
    owner: 'Cloudflare, Inc.',
    category: 'Security & Rate Limiting',
    purpose: 'Helps Cloudflare distinguish individual visitors who share an IP address when a site enables the relevant rate-limiting option.',
    privacyThreat: 'low',
    breakageImpact: 'medium',
    confidence: 'verified',
    sources: [{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'cf_ob_info': {
    displayName: 'Cloudflare Always Online Diagnostic',
    owner: 'Cloudflare, Inc.',
    category: 'Site Infrastructure',
    purpose: 'Stores diagnostic information including the origin server HTTP status, Ray ID and serving data centre for Cloudflare Always Online.',
    privacyThreat: 'low',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  'cf_use_ob': {
    displayName: 'Cloudflare Always Online Routing',
    owner: 'Cloudflare, Inc.',
    category: 'Site Infrastructure',
    purpose: 'Tells Cloudflare to retrieve a requested resource from the Always Online cache using the designated port.',
    privacyThreat: 'low',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Cloudflare cookies documentation","url":"https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  "_Secure-ENID": {
    displayName: 'Google Search Preferences Identifier',
      owner: 'Google LLC',
      category: 'Preferences & Personalisation',
      purpose: 'Remembers Google Search preferences and other settings, such as language and SafeSearch. Google documents this cookie as an alternative to NID depending on cookie choices.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "__Secure-YNID": {
    displayName: 'YouTube Preferences and Analytics Identifier',
      owner: 'Google LLC',
      category: 'Preferences & Analytics',
      purpose: 'A YouTube cookie used for purposes similar to NID, including service preferences and analytics. Its exact use can depend on YouTube configuration and account settings.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "__Secure-YENID": {
    displayName: 'YouTube Preferences Identifier',
      owner: 'Google LLC',
      category: 'Preferences & Personalisation',
      purpose: 'Stores YouTube preference information and helps detect or resolve service problems.',
      privacyThreat: 'low',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "VISITOR_INFO1_LIVE": {
    displayName: 'YouTube Visitor and Recommendation Identifier',
      owner: 'Google LLC',
      category: 'Personalisation & Analytics',
      purpose: 'May support personalised YouTube recommendations based on previous views and searches. Google also documents this name as being superseded by __Secure-YNID in relevant contexts.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "DSID": {
    displayName: 'Google Signed-In Advertising Identifier',
      owner: 'Google LLC',
      category: 'Advertising & Personalisation',
      purpose: 'Identifies a signed-in Google user on non-Google sites so that the user's advertising personalisation setting can be respected.',
      privacyThreat: 'high',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "id": {
    displayName: 'Google Advertising Preference Cookie',
      owner: 'Google LLC',
      category: 'Advertising & Personalisation',
      purpose: 'Used in Google's advertising systems. When personalised ads are disabled, Google says this cookie can remember that preference so ads are not personalised.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'likely',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "SOCS": {
    displayName: 'Google Cookie Choice Record',
      owner: 'Google LLC',
      category: 'Consent & Preferences',
      purpose: 'Stores a user's state regarding their Google cookie choices.',
      privacyThreat: 'low',
      breakageImpact: 'medium',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "SID": {
    displayName: 'Google Account Authentication Cookie',
      owner: 'Google LLC',
      category: 'Authentication & Security',
      purpose: 'Contains a digitally signed and encrypted record associated with a Google Account ID and recent sign-in time, helping authenticate the account.',
      privacyThreat: 'low',
      breakageImpact: 'critical',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "HSID": {
    displayName: 'Google Account Security Cookie',
      owner: 'Google LLC',
      category: 'Authentication & Security',
      purpose: 'Contains a digitally signed and encrypted record associated with a Google Account ID and recent sign-in time, helping protect account access.',
      privacyThreat: 'low',
      breakageImpact: 'critical',
      confidence: 'verified',
      sources: [
      {
        name: 'How Google uses cookies',
          url: 'https://policies.google.com/technologies/cookies?hl=en-GB',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "_uetsid": {
    displayName: 'Microsoft Advertising Session Identifier',
      owner: 'Microsoft Corporation',
      category: 'Advertising & Conversion Measurement',
      purpose: 'Stores a session identifier for a unique session on the website, used by Microsoft Advertising Universal Event Tracking (UET) to measure activity and conversions.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'Microsoft Advertising UET cookie reference',
          url: 'https://github.com/MicrosoftDocs/Advertising/blob/main/advertising/msa-help/hlp_BA_CONC_UET_FAQ_2.md',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "_uetvid": {
    displayName: 'Microsoft Advertising Visitor Identifier',
      owner: 'Microsoft Corporation',
      category: 'Advertising & Conversion Measurement',
      purpose: 'Stores a pseudonymous visitor identifier used by Microsoft Advertising UET to recognise a visitor across visits and support conversion measurement and audience features.',
      privacyThreat: 'high',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'Microsoft Advertising UET cookie reference',
          url: 'https://github.com/MicrosoftDocs/Advertising/blob/main/advertising/msa-help/hlp_BA_CONC_UET_FAQ_2.md',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "_uetclxid": {
    displayName: 'Microsoft Advertising Commerce Click Identifier',
      owner: 'Microsoft Corporation',
      category: 'Advertising & Conversion Measurement',
      purpose: 'Stores a click identifier used to improve conversion tracking and ad measurement for eligible commerce or product-listing referrals.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'Microsoft Advertising UET cookie reference',
          url: 'https://github.com/MicrosoftDocs/Advertising/blob/main/advertising/msa-help/hlp_BA_CONC_UET_FAQ_2.md',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
  "_uetmsclkid": {
    displayName: 'Microsoft Advertising Click Identifier',
      owner: 'Microsoft Corporation',
      category: 'Advertising & Conversion Measurement',
      purpose: 'Stores the Microsoft Click ID when auto-tagging is enabled, helping associate a visit and later conversion with an advertising click.',
      privacyThreat: 'medium',
      breakageImpact: 'low',
      confidence: 'verified',
      sources: [
      {
        name: 'Microsoft Advertising UET cookie reference',
          url: 'https://github.com/MicrosoftDocs/Advertising/blob/main/advertising/msa-help/hlp_BA_CONC_UET_FAQ_2.md',
          type: 'official'
      }
    ],
      lastReviewed: '2026-12-31'
  },
};

// Pattern-based matches for cookie names that embed a property/site-specific suffix.
export const PATTERN_DICTIONARY = [
  {
    pattern: /^_ga_[A-Z0-9]+$/,
    displayName: 'Google Analytics 4 Session Identifier',
    owner: 'Google LLC',
    category: 'Analytics & Tracking',
    purpose: 'Property-specific Google Analytics 4 cookie used to persist session state and engagement metrics for this site.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'verified',
    sources: [{"name":"Google Analytics 4 cookie usage","url":"https://support.google.com/analytics/answer/11397207?hl=en","type":"official"}],
    lastReviewed: '2026-12-31',
  },
  {
    pattern: /^__utm[a-z]$/,
    displayName: 'Legacy Google Analytics (Urchin) Identifier',
    owner: 'Google LLC',
    category: 'Analytics & Tracking',
    purpose: 'Legacy Google Analytics cookie used to track visitor sessions, traffic sources, and campaign data.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
    confidence: 'likely',
    sources: [{"name":"UK Government cookie details","url":"https://changestoukcompanylaw.campaign.gov.uk/cookie-details/","type":"public-sector"}],
    lastReviewed: '2026-12-31',
  },
  {
    pattern: /^_gcl_/,
    displayName: 'Google Ads Conversion Linker',
    owner: 'Google LLC',
    category: 'Advertising & Cross-Site Tracking',
    purpose: 'Stores and links ad click information to conversions for Google Ads campaign measurement.',
    privacyThreat: 'high',
    breakageImpact: 'low',
  },
  {
    pattern: /^_hj/,
    displayName: 'Hotjar Session Recording',
    owner: 'Hotjar Ltd.',
    category: 'Analytics & Tracking',
    purpose: 'Used by Hotjar to record session activity such as clicks, scrolls, and mouse movement for UX analytics.',
    privacyThreat: 'medium',
    breakageImpact: 'low',
  },
];


// Fallback substring patterns suggesting a tracking/identity purpose when the
// dictionary has no exact or pattern match.
export const TRACKER_PATTERNS = [
  /uid/, /sess/, /dist[_-]?id/, /track/, /visitor/, /client[_-]?id/, /analytics/, /campaign/, /affiliate/,
];



export const COOKIE_DATABASE_VERSION = 3;

// Pattern entries are evaluated in declaration order after exact-name matches.
export const COOKIE_DATABASE = {
  version: COOKIE_DATABASE_VERSION,
  entries: COOKIE_DICTIONARY,
  patterns: PATTERN_DICTIONARY,
};
