import { classifyCookie } from './classifier.js';
import { StorageManager } from './storage.js';
import { createIdentityHash, sanitizeInput, isIncognito } from '../lib/utils.js';
import { getETLDPlus1, isThirdParty } from '../lib/psl.js';

let storageQueue = [];
const STORAGE_ALARM_NAME = 'batch_storage_write';
const storage = new StorageManager();

const state = {
  identityMap: new Map(),
  circuitBreakers: new Map(),
  tabDomainCache: new Map(),
  isRestored: false,
  tabTopURLs: new Map(),
  recentSetCookieContexts: []
};

const CIRCUIT_BREAKER_THRESHOLD = 50;
const CIRCUIT_BREAKER_COOLDOWN = 10000;
const NOTIFICATION_BUFFER_DELAY = 800;
const SESSION_BACKUP_KEY = 'cg_session_state_v2';
const SAVE_ALARM_NAME = 'save_state_debounce';
const SELF_REMOVAL_TTL = 2000;
const TEMP_BLOCK_EXPIRY_ALARM = 'temporary_cookie_block_expiry';
const ALLOWED_BLOCK_DURATIONS = [60 * 60 * 1000, 6 * 60 * 60 * 1000, 24 * 60 * 60 * 1000, 7 * 24 * 60 * 60 * 1000];

let notificationTimers = new Map();
let notificationDomains = new Map();
const pendingSelfRemovals = new Map();

// In-memory mirror of cg_blocked_domains (Map<storeId, Set<etld>>) so the
// cookies.onChanged listener can make a synchronous block/circuit-breaker
// decision without crossing an async storage boundary on every event.
const blockedDomainsCache = new Map();
// Map<storeId, Map<identityHash, rule>> for exact-cookie enforcement.
const blockedCookiesCache = new Map();

function isBlocked(storeId, etld) {
  const domains = blockedDomainsCache.get(storeId);
  return !!domains && domains.has(etld);
}

function cacheBlock(storeId, etld) {
  let domains = blockedDomainsCache.get(storeId);
  if (!domains) {
    domains = new Set();
    blockedDomainsCache.set(storeId, domains);
  }
  domains.add(etld);
}

function cacheUnblock(storeId, etld) {
  const domains = blockedDomainsCache.get(storeId);
  if (!domains) return;
  domains.delete(etld);
  if (domains.size === 0) {
    blockedDomainsCache.delete(storeId);
  }
}

function cacheBlockedCookie(identityHash, cookie) {
  const storeId = cookie.storeId || '';
  let rules = blockedCookiesCache.get(storeId);
  if (!rules) { rules = new Map(); blockedCookiesCache.set(storeId, rules); }
  rules.set(identityHash, cookie);
}

function cacheUnblockedCookie(identityHash, storeId) {
  const rules = blockedCookiesCache.get(storeId || '');
  if (!rules) return;
  rules.delete(identityHash);
  if (rules.size === 0) blockedCookiesCache.delete(storeId || '');
}

function isCookieBlocked(identityHash, storeId) {
  const rule = blockedCookiesCache.get(storeId || '')?.get(identityHash);
  return !!rule && (!Number.isFinite(rule.expiresAt) || rule.expiresAt > Date.now());
}

async function loadBlockedCookiesCache() {
  blockedCookiesCache.clear();
  const rules = await storage.getBlockedCookies();
  for (const [identityHash, cookie] of Object.entries(rules)) {
    cacheBlockedCookie(identityHash, cookie);
  }
}

async function purgeBlockedCookiesOnStartup() {
  const rules = await storage.getBlockedCookies();
  if (!Object.keys(rules).length) return;
  let cookies = [];
  try { cookies = await browser.cookies.getAll({ partitionKey: {} }); }
  catch (_) { cookies = await browser.cookies.getAll({}); }
  for (const cookie of cookies) {
    const identityHash = await createIdentityHash(cookie);
    if (!isCookieBlocked(identityHash, cookie.storeId)) continue;
    await removeCookieRecord(cookie, identityHash);
    state.identityMap.delete(identityHash);
  }
}

async function loadBlockedDomainsCache() {
  blockedDomainsCache.clear();
  const blocked = await storage.getBlockedDomains();
  for (const [storeId, domains] of Object.entries(blocked)) {
    blockedDomainsCache.set(storeId, new Set(Object.keys(domains)));
  }
}

function buildCookieUrl(cookie) {
  const protocol = cookie.secure ? 'https' : 'http';
  const domain = cookie.domain.startsWith('.') ? cookie.domain.slice(1) : cookie.domain;
  return `${protocol}://${domain}${cookie.path}`;
}

async function removeCookieRecord(cookie, identityHash) {
  pendingSelfRemovals.set(identityHash, Date.now());
  setTimeout(() => pendingSelfRemovals.delete(identityHash), SELF_REMOVAL_TTL);

  try {
    const removeDetails = {
      url: buildCookieUrl(cookie),
      name: cookie.name,
      storeId: cookie.storeId,
    };
    // Firefox may require firstPartyDomain when First-Party Isolation is enabled.
    removeDetails.firstPartyDomain = cookie.firstPartyDomain ?? '';
    if (cookie.partitionKey) {
      removeDetails.partitionKey = cookie.partitionKey;
    }
    const removed = await browser.cookies.remove(removeDetails);
    if (!removed) {
      pendingSelfRemovals.delete(identityHash);
      return { success: false, reason: 'Firefox did not remove the cookie.' };
    }
    return { success: true, removed };
  } catch (e) {
    console.error('[CookieTrace] Cookie removal failed:', e);
    pendingSelfRemovals.delete(identityHash);
    return { success: false, reason: e.message || 'Cookie removal failed.' };
  }
}


// Correlate Firefox cookie-change events with the HTTP response that carried
// Set-Cookie. The cookie API event itself has no top-level-page field. We keep
// only cookie identity metadata and page/request URLs; cookie values are never
// read into or retained by this correlation layer.
const COOKIE_CONTEXT_TTL = 8000;
const MAX_PENDING_COOKIE_CONTEXTS = 500;

function safeUrl(value) {
  try {
    const u = new URL(value);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch (_) { return ''; }
}

function hostFromUrl(value) {
  try { return new URL(value).hostname.toLowerCase().replace(/\.$/, ''); }
  catch (_) { return ''; }
}

function currentTopUrl(details) {
  // frameAncestors is ordered from immediate parent to top-level ancestor.
  const ancestors = Array.isArray(details.frameAncestors) ? details.frameAncestors : [];
  const topAncestor = ancestors.length ? ancestors[ancestors.length - 1].url : '';
  const remembered = state.tabTopURLs.get(details.tabId) || '';
  if (topAncestor) return topAncestor;
  if (details.type === 'main_frame' && details.frameId === 0) return details.url;
  return remembered;
}

function parseSetCookieIdentity(line, responseHost) {
  const parts = String(line || '').split(';');
  const first = parts.shift() || '';
  const eq = first.indexOf('=');
  if (eq <= 0) return null;
  const name = first.slice(0, eq).trim();
  if (!name) return null;
  let domain = responseHost;
  let path = '/';
  let explicitDomain = false;
  for (const part of parts) {
    const i = part.indexOf('=');
    const key = (i < 0 ? part : part.slice(0, i)).trim().toLowerCase();
    const value = i < 0 ? '' : part.slice(i + 1).trim();
    if (key === 'domain' && value) { domain = value.toLowerCase().replace(/^\./, ''); explicitDomain = true; }
    if (key === 'path' && value.startsWith('/')) path = value;
  }
  return { name, domain, path, explicitDomain };
}

function domainsCouldMatch(cookieDomain, responseCookieDomain) {
  const a = String(cookieDomain || '').toLowerCase().replace(/^\./, '');
  const b = String(responseCookieDomain || '').toLowerCase().replace(/^\./, '');
  return !!a && !!b && (a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`));
}

function rememberSetCookieResponse(details) {
  const topUrl = currentTopUrl(details);
  if (!topUrl || details.tabId < 0) return;
  const responseHost = hostFromUrl(details.url);
  if (!responseHost) return;
  const headers = details.responseHeaders || [];
  for (const header of headers) {
    if (String(header.name || '').toLowerCase() !== 'set-cookie' || !header.value) continue;
    // Header values are parsed transiently for the cookie name and attributes;
    // neither values nor raw Set-Cookie strings are retained.
    const identity = parseSetCookieIdentity(header.value, responseHost);
    if (!identity) continue;
    state.recentSetCookieContexts.push({
      ...identity,
      responseHost,
      responseUrl: safeUrl(details.url),
      topUrl: safeUrl(topUrl),
      tabId: details.tabId,
      storeId: details.cookieStoreId || '',
      timestamp: Date.now()
    });
  }
  const cutoff = Date.now() - COOKIE_CONTEXT_TTL;
  state.recentSetCookieContexts = state.recentSetCookieContexts
    .filter(item => item.timestamp >= cutoff)
    .slice(-MAX_PENDING_COOKIE_CONTEXTS);
}

function correlateCookieContext(cookie) {
  const now = Date.now();
  const cutoff = now - COOKIE_CONTEXT_TTL;
  state.recentSetCookieContexts = state.recentSetCookieContexts.filter(item => item.timestamp >= cutoff);
  const cookieDomain = String(cookie.domain || '').replace(/^\./, '').toLowerCase();
  const candidates = state.recentSetCookieContexts.filter(item =>
    item.name === cookie.name &&
    domainsCouldMatch(cookieDomain, item.domain) &&
    (!item.storeId || !cookie.storeId || item.storeId === cookie.storeId) &&
    (!item.explicitDomain || cookieDomain === item.domain || cookieDomain.endsWith(`.${item.domain}`))
  );
  if (!candidates.length) return null;
  // If several responses match but point to different top-level pages, do not
  // guess. A unique page is sufficient even if multiple same-page responses exist.
  const byTopPage = new Map();
  for (const item of candidates) {
    const previous = byTopPage.get(item.topUrl);
    if (!previous || item.timestamp > previous.timestamp) byTopPage.set(item.topUrl, item);
  }
  if (byTopPage.size !== 1) return null;
  const match = [...byTopPage.values()][0];
  const thirdParty = isThirdParty(cookie.domain, match.topUrl);
  return {
    topLevelUrl: match.topUrl,
    responseUrl: match.responseUrl,
    responseHost: match.responseHost,
    tabId: match.tabId,
    observedAt: match.timestamp,
    relation: thirdParty === null ? 'unknown' : thirdParty ? 'cross-site' : 'same-site',
    isThirdParty: thirdParty,
    attributionMethod: 'Matched Set-Cookie response to Firefox cookie-change event'
  };
}

browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const candidate = changeInfo.url || (changeInfo.status === 'loading' ? tab.url : '');
  if (candidate && /^https?:/i.test(candidate)) state.tabTopURLs.set(tabId, candidate);
});
browser.tabs.onRemoved.addListener(tabId => state.tabTopURLs.delete(tabId));
browser.webNavigation.onCommitted.addListener(details => {
  if (details.frameId === 0 && details.tabId >= 0 && /^https?:/i.test(details.url)) {
    state.tabTopURLs.set(details.tabId, details.url);
  }
});
browser.webNavigation.onHistoryStateUpdated.addListener(details => {
  if (details.frameId === 0 && details.tabId >= 0 && /^https?:/i.test(details.url)) {
    state.tabTopURLs.set(details.tabId, details.url);
  }
});
browser.tabs.query({}).then(tabs => {
  for (const tab of tabs) if (tab.id >= 0 && tab.url && /^https?:/i.test(tab.url)) state.tabTopURLs.set(tab.id, tab.url);
}).catch(() => {});
browser.webRequest.onHeadersReceived.addListener(
  rememberSetCookieResponse,
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

async function queueHistoryEvent(event, isPrivate) {
  if (isPrivate) return;

  storageQueue.push(event);

  const alarm = await browser.alarms.get(STORAGE_ALARM_NAME);
  if (!alarm) {
    browser.alarms.create(STORAGE_ALARM_NAME, { delayInMinutes: 0.05 });
  }
}

browser.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    await browser.tabs.create({ url: browser.runtime.getURL('popup/popup.html?firstLaunch=true') });
  }
  await init();
});

browser.runtime.onStartup.addListener(init);

browser.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === SAVE_ALARM_NAME) {
    try {
      const serialized = Array.from(state.identityMap.entries());
      await browser.storage.session.set({ [SESSION_BACKUP_KEY]: serialized });
    } catch (e) {
      console.error('[CookieTrace] State save failed:', e);
    }
  }
  else if (alarm.name === STORAGE_ALARM_NAME) {
    await flushStorageQueue();
  }
  else if (alarm.name === TEMP_BLOCK_EXPIRY_ALARM) {
    await storage.removeExpiredBlockedCookies();
    await loadBlockedCookiesCache();
    await scheduleBlockedCookieExpiry();
  }
});

async function flushStorageQueue() {
  if (storageQueue.length === 0) return;
  
  const batch = [...storageQueue];
  storageQueue = [];
  
  try {
    await storage.appendEvents(batch);
  } catch (e) {
    console.error('[CookieTrace] Storage flush failed:', e);
  }
}

async function scheduleBlockedCookieExpiry() {
  await browser.alarms.clear(TEMP_BLOCK_EXPIRY_ALARM);
  const rules = await storage.getBlockedCookies();
  const nextExpiry = Object.values(rules)
    .map(rule => rule.expiresAt)
    .filter(expiresAt => Number.isFinite(expiresAt) && expiresAt > Date.now())
    .reduce((earliest, expiresAt) => Math.min(earliest, expiresAt), Infinity);
  if (Number.isFinite(nextExpiry)) {
    browser.alarms.create(TEMP_BLOCK_EXPIRY_ALARM, { when: nextExpiry });
  }
}

async function init() {
  await storage.init();
  await loadBlockedDomainsCache();
  await storage.removeExpiredBlockedCookies();
  await loadBlockedCookiesCache();
  await scheduleBlockedCookieExpiry();
  await purgeBlockedDomainsOnStartup();
  await purgeBlockedCookiesOnStartup();
  await restoreSessionState();

  if (state.identityMap.size === 0) {
    await hydrateCookies();
  }

  state.isRestored = true;
  console.log('[CookieTrace] System Initialized. Tracking:', state.identityMap.size, 'cookies');
}

// Sweeps the live cookie jar (not the in-memory identityMap) for every
// (storeId, etld) pair currently blocked, so domains dropped from tracking by
// the circuit breaker or a missed event are still purged on restart.
async function purgeBlockedDomainsOnStartup() {
  for (const [storeId, domains] of blockedDomainsCache.entries()) {
    for (const etld of domains) {
      try {
        const matching = await browser.cookies.getAll({ domain: etld, storeId });
        for (const cookie of matching) {
          const identityHash = await createIdentityHash(cookie);
          state.identityMap.delete(identityHash);
          await removeCookieRecord(cookie, identityHash);
        }
      } catch (e) {
        console.error('[CookieTrace] Startup purge failed for', storeId, etld, e);
      }
    }
  }
}

browser.cookies.onChanged.addListener(async (changeInfo) => {
  const { cookie, removed, cause } = changeInfo;

  const etld = getETLDPlus1(cookie.domain);
  const blocked = isBlocked(cookie.storeId, etld);

  // Circuit breaker is evaluated synchronously, before any await/storage I/O,
  // for every domain. For non-blocked domains it's a hard stop. For blocked
  // domains it does NOT gate enforcement below (createIdentityHash,
  // pendingSelfRemovals, removeCookieRecord) — a tracker spamming writes to
  // trip the breaker must not be rewarded with a cookie that survives the
  // cooldown. It only gates the optional history/alarm bookkeeping further
  // down, since the coalesced 'blocked' row already reflects the episode.
  const breakerTripped = checkCircuitBreaker(etld);

  if (!state.isRestored) await restoreSessionState();

  const isPrivate = isIncognito(cookie.storeId);
  const identityHash = await createIdentityHash(cookie);

  if (removed && pendingSelfRemovals.delete(identityHash)) {
    return;
  }

  // Exact-cookie rules are evaluated independently of domain-wide rules.
  // Firefox reports the cookie change after storage, so enforcement removes
  // the matching cookie immediately after the onChanged event.
  if (!removed && isCookieBlocked(identityHash, cookie.storeId)) {
    state.identityMap.delete(identityHash);
    const removal = await removeCookieRecord(cookie, identityHash);
    if (removal?.success && !isPrivate) {
      await queueHistoryEvent({
        identityHash: `blocked-cookie:${identityHash}`,
        timestamp: Date.now(),
        action: 'blocked_cookie',
        name: sanitizeInput(cookie.name),
        domain: sanitizeInput(cookie.domain),
        path: sanitizeInput(cookie.path),
        storeId: cookie.storeId,
        count: 1,
        lastSeen: Date.now(),
        isIncognito: false
      }, false);
    }
    return;
  }

  if (!blocked && breakerTripped) return;

  if (blocked) {
    if (removed) {
      return;
    }

    state.identityMap.delete(identityHash);
    await removeCookieRecord(cookie, identityHash);

    // History/alarm bookkeeping is rate-limited once the breaker trips:
    // skipping extra increments here avoids redundant storage/alarm IPC
    // during a storm without affecting enforcement, which already ran above.
    if (breakerTripped) return;

    // Enforcement runs uniformly regardless of settings.incognitoEnabled.
    // queueHistoryEvent no-ops for private events, so the RAM-only promise
    // for private browsing is preserved without skipping the removal itself.
    await queueHistoryEvent({
      identityHash: `blocked:${cookie.storeId}:${etld}`,
      timestamp: Date.now(),
      action: 'blocked',
      domain: sanitizeInput(etld),
      etld,
      storeId: cookie.storeId,
      count: 1,
      lastSeen: Date.now(),
      isIncognito: isPrivate
    }, isPrivate);

    return;
  }

  if (isPrivate) {
    const settings = await storage.getSettings();
    if (!settings.incognitoEnabled) return;
  }

  const mutedDomains = await storage.getMutedDomains();
  if (mutedDomains[etld]) return;

  const existing = state.identityMap.get(identityHash);
  const originContext = !removed ? correlateCookieContext(cookie) : null;
  const is3rdParty = originContext ? originContext.isThirdParty : null;

  if (existing && !removed) {
    existing.lastSeen = Date.now();
    existing.changeCount++;
    if (originContext) {
      existing.originContext = originContext;
      existing.isThirdParty = is3rdParty;
      existing.riskLevel = classifyCookie(cookie, is3rdParty);
    }
    triggerStateSave();
    return;
  }

  let classification = 'low';
  if (!removed) {
    classification = classifyCookie(cookie, is3rdParty);
  }

  const eventRecord = {
    identityHash,
    timestamp: Date.now(),
    action: removed ? 'removed' : 'added',
    cause: cause || 'unknown',
    name: sanitizeInput(cookie.name),
    domain: sanitizeInput(cookie.domain),
    path: sanitizeInput(cookie.path),
    etld,
    storeId: cookie.storeId,
    firstPartyDomain: cookie.firstPartyDomain ?? '',
    riskLevel: classification,
    isThirdParty: is3rdParty,
    originContext,
    isPartitioned: !!cookie.partitionKey,
    partitionKey: cookie.partitionKey || null,
    secure: cookie.secure,
    httpOnly: cookie.httpOnly,
    sameSite: cookie.sameSite,
    session: cookie.session,
    expirationDate: cookie.expirationDate || null,
    changeCount: 1,
    lastSeen: Date.now(),
    isIncognito: isPrivate
  };

  if (removed) {
    state.identityMap.delete(identityHash);
  } else {
    state.identityMap.set(identityHash, eventRecord);
  }

  triggerStateSave();

  if (!removed && classification === 'high' && !isPrivate) {
    scheduleNotification(etld);
  }

  await queueHistoryEvent(eventRecord, isPrivate);
});

async function restoreSessionState() {
  try {
    const data = await browser.storage.session.get(SESSION_BACKUP_KEY);
    if (data[SESSION_BACKUP_KEY]) {
      state.identityMap = new Map(data[SESSION_BACKUP_KEY]);
    }
  } catch (e) {
    console.warn('[CookieTrace] State restore failed:', e);
  }
}

function triggerStateSave() {
  browser.alarms.create(SAVE_ALARM_NAME, { delayInMinutes: 0.05 });
}

async function hydrateCookies() {
  try {
    let allCookies;
    try {
      allCookies = await browser.cookies.getAll({ partitionKey: {} });
    } catch (_) {
      allCookies = await browser.cookies.getAll({});
    }
    const settings = await storage.getSettings();

    for (const cookie of allCookies) {
      const etld = getETLDPlus1(cookie.domain);

      // Blocked-domain enforcement runs uniformly regardless of incognito
      // tracking settings; purgeBlockedDomainsOnStartup() should already have
      // caught these, this is a defense-in-depth fallback.
      if (isBlocked(cookie.storeId, etld)) {
        const identityHash = await createIdentityHash(cookie);
        await removeCookieRecord(cookie, identityHash);
        continue;
      }

      const isPrivate = isIncognito(cookie.storeId);
      if (isPrivate && !settings.incognitoEnabled) continue;

      const is3rdParty = null;

      const classification = classifyCookie(cookie, is3rdParty);

      const identityHash = await createIdentityHash(cookie);
      
      state.identityMap.set(identityHash, {
        identityHash,
        timestamp: Date.now(),
        action: 'hydrated',
        name: sanitizeInput(cookie.name),
        domain: sanitizeInput(cookie.domain),
        path: sanitizeInput(cookie.path),
        etld,
        storeId: cookie.storeId,
        firstPartyDomain: cookie.firstPartyDomain ?? '',
        riskLevel: classification,
        isThirdParty: is3rdParty,
        originContext: null,
        isPartitioned: !!cookie.partitionKey,
        partitionKey: cookie.partitionKey || null,
        secure: cookie.secure,
        httpOnly: cookie.httpOnly,
        sameSite: cookie.sameSite,
        session: cookie.session,
        expirationDate: cookie.expirationDate || null,
        changeCount: 1,
        lastSeen: Date.now(),
        isIncognito: isPrivate
      });
    }
    triggerStateSave();
  } catch (e) {
    console.error('[CookieTrace] Hydration failed:', e);
  }
}

function checkCircuitBreaker(domain) {
  const now = Date.now();
  const breaker = state.circuitBreakers.get(domain) || { count: 0, resetTime: now + 1000 };

  if (now > breaker.resetTime) {
    breaker.count = 1;
    breaker.resetTime = now + 1000;
  } else {
    breaker.count++;
  }

  state.circuitBreakers.set(domain, breaker);

  if (breaker.count > CIRCUIT_BREAKER_THRESHOLD) {
    if (!breaker.tripTime) {
      breaker.tripTime = now;
      console.warn(`[CookieTrace] Circuit breaker tripped: ${domain}`);
    }
    return (now - breaker.tripTime) < CIRCUIT_BREAKER_COOLDOWN;
  }
  return false;
}

function scheduleNotification(domain) {
  if (notificationTimers.has(domain)) return;
  
  const id = setTimeout(() => {
    const notificationId = `cg-alert-${domain}-${Date.now()}`;
    notificationDomains.set(notificationId, domain);
    
    browser.notifications.create(notificationId, {
      type: 'basic',
      iconUrl: '../assets/icons/icon48.png',
      title: 'CookieTrace Alert',
      message: `High-risk tracking detected: ${domain}`
    });
    notificationTimers.delete(domain);
  }, NOTIFICATION_BUFFER_DELAY);
  
  notificationTimers.set(domain, id);
}

browser.notifications.onClicked.addListener(async (notificationId) => {
  const domain = notificationDomains.get(notificationId);
  
  await browser.windows.create({
    url: browser.runtime.getURL(`popup/popup.html?domain=${encodeURIComponent(domain || '')}`),
    type: 'popup',
    width: 616,
    height: 600,
    top: 0,
    left: screen.width - 380
  });
  
  browser.notifications.clear(notificationId);
  notificationDomains.delete(notificationId);
});

browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      if (message.type === 'GET_COOKIES') {
        if (!state.isRestored) await restoreSessionState();
        sendResponse({
          cookies: Array.from(state.identityMap.values()),
          circuitBreakers: Array.from(state.circuitBreakers.entries())
            .filter(([_, b]) => b.tripTime && (Date.now() - b.tripTime < CIRCUIT_BREAKER_COOLDOWN))
            .map(([d]) => d)
        });
      }
      else if (message.type === 'GET_HISTORY') {
        const history = await storage.getHistory(message.limit || 100);
        sendResponse({ history });
      }
      else if (message.type === 'MUTE_DOMAIN') {
        await storage.muteDomain(message.domain, true);
        sendResponse({ success: true });
      }
      else if (message.type === 'UNMUTE_DOMAIN') {
        await storage.unmuteDomain(message.domain);
        sendResponse({ success: true });
      }
      else if (message.type === 'DELETE_COOKIE') {
        const record = state.identityMap.get(message.identityHash);
        if (!record) {
          sendResponse({ error: 'Cookie not found' });
          return;
        }

        const removal = await removeCookieRecord(record, message.identityHash);
        if (!removal?.success) {
          sendResponse({ error: removal?.reason || 'Firefox did not remove the cookie.' });
          return;
        }
        state.identityMap.delete(message.identityHash);
        triggerStateSave();

        await queueHistoryEvent({
          identityHash: message.identityHash,
          timestamp: Date.now(),
          action: 'deleted',
          name: record.name,
          domain: record.domain,
          etld: record.etld,
          storeId: record.storeId,
          riskLevel: record.riskLevel,
          isThirdParty: record.isThirdParty,
          changeCount: 1,
          lastSeen: Date.now(),
          isIncognito: record.isIncognito
        }, record.isIncognito);

        sendResponse({ success: true });
      }
      else if (message.type === 'GET_BLOCKED_COOKIES') {
        sendResponse({ rules: await storage.getBlockedCookies() });
      }
      else if (message.type === 'BLOCK_COOKIE') {
        const cookie = message.cookie;
        if (!cookie || !cookie.name || !cookie.domain || !cookie.storeId) {
          sendResponse({ error: 'A complete cookie identity is required.' });
          return;
        }
        // Prefer the hash already attached to the monitored record. This also
        // preserves the exact identity for records restored from an older
        // session snapshot that may not contain firstPartyDomain metadata.
        const identityHash = cookie.identityHash || await createIdentityHash(cookie);
        let liveCookie = null;
        let lookupSucceeded = false;
        try {
          let allCookies;
          try { allCookies = await browser.cookies.getAll({ partitionKey: {} }); }
          catch (_) { allCookies = await browser.cookies.getAll({}); }
          lookupSucceeded = true;
          for (const candidate of allCookies) {
            if (await createIdentityHash(candidate) === identityHash) {
              liveCookie = candidate;
              break;
            }
          }
        } catch (lookupError) {
          console.warn('[CookieTrace] Could not refresh cookie metadata before blocking:', lookupError);
        }

        // A history event may describe a cookie that no longer exists and may
        // not contain all fields required by cookies.remove(). Save the rule
        // without attempting removal when the live-cookie lookup confirms it
        // is already absent. Future recreations will still be intercepted.
        if (!liveCookie && !lookupSucceeded && !cookie.path) {
          sendResponse({ error: 'Could not verify whether this historical cookie still exists. Refresh and try again.' });
          return;
        }

        const ruleCookie = liveCookie || cookie;
        if (message.durationMs !== undefined && message.durationMs !== null &&
            !ALLOWED_BLOCK_DURATIONS.includes(message.durationMs)) {
          sendResponse({ error: 'Unsupported temporary blocking duration.' });
          return;
        }
        const rule = await storage.blockCookie(identityHash, ruleCookie, message.durationMs ?? null);
        cacheBlockedCookie(identityHash, rule);
        await scheduleBlockedCookieExpiry();

        if (!liveCookie) {
          state.identityMap.delete(identityHash);
          triggerStateSave();
          sendResponse({ success: true, identityHash, rule });
          return;
        }

        const removal = await removeCookieRecord(liveCookie, identityHash);
        if (!removal?.success) {
          // Keep the rule active: if Firefox refused this removal, a later
          // update event or startup sweep can enforce it again.
          sendResponse({ error: removal?.reason || 'Rule saved, but Firefox did not remove the existing cookie.' });
          return;
        }
        state.identityMap.delete(identityHash);
        triggerStateSave();
        sendResponse({ success: true, identityHash, rule });
      }
      else if (message.type === 'UNBLOCK_COOKIE') {
        const identityHash = message.identityHash;
        const storeId = message.storeId;
        if (!identityHash || !storeId) {
          sendResponse({ error: 'Cookie identity and storeId are required.' });
          return;
        }
        await storage.unblockCookie(identityHash);
        cacheUnblockedCookie(identityHash, storeId);
        await scheduleBlockedCookieExpiry();
        sendResponse({ success: true });
      }
      else if (message.type === 'BLOCK_DOMAIN') {
        const domain = message.domain;
        const storeId = message.storeId;

        if (!domain || !storeId) {
          sendResponse({ error: 'domain and storeId are required' });
          return;
        }

        await storage.blockDomain(storeId, domain, true);
        cacheBlock(storeId, domain);

        // Purge sweep queries the live cookie jar directly rather than the
        // in-memory identityMap, guaranteeing completeness even for cookies
        // the circuit breaker previously caused us to drop from tracking.
        let removedCount = 0;
        try {
          const matchingCookies = await browser.cookies.getAll({ domain, storeId });
          for (const cookie of matchingCookies) {
            const identityHash = await createIdentityHash(cookie);
            state.identityMap.delete(identityHash);
            const removal = await removeCookieRecord(cookie, identityHash);
            if (removal?.success) removedCount++;
          }
        } catch (e) {
          console.error('[CookieTrace] Block purge sweep failed:', e);
        }

        triggerStateSave();

        const isPrivate = isIncognito(storeId);
        await queueHistoryEvent({
          identityHash: `blocked:${storeId}:${domain}`,
          timestamp: Date.now(),
          action: 'blocked',
          domain: sanitizeInput(domain),
          etld: domain,
          storeId,
          count: removedCount,
          lastSeen: Date.now(),
          isIncognito: isPrivate
        }, isPrivate);

        sendResponse({ success: true, removedCount });
      }
      else if (message.type === 'UNBLOCK_DOMAIN') {
        const domain = message.domain;
        const storeId = message.storeId;

        if (!domain || !storeId) {
          sendResponse({ error: 'domain and storeId are required' });
          return;
        }

        await storage.unblockDomain(storeId, domain);
        cacheUnblock(storeId, domain);

        // Close out the history episode so a future block on this domain
        // starts a fresh entry rather than resuming the old running count.
        await storage.closeBlockEpisode(`blocked:${storeId}:${domain}`);

        sendResponse({ success: true });
      }
      else if (message.type === 'GET_DOMAIN_STATS') {
        const domain = message.domain;
        const storeId = message.storeId;

        try {
          const query = storeId ? { domain, storeId } : { domain };
          const cookiesForDomain = await browser.cookies.getAll(query);

          const stats = {
            cookieCount: cookiesForDomain.length,
            thirdPartyCount: 0,
            riskCounts: { low: 0, medium: 0, high: 0 },
          };

          for (const cookie of cookiesForDomain) {
            const is3rdParty = isThirdParty(cookie.domain, null);
            const classification = classifyCookie(cookie, is3rdParty);

            if (is3rdParty) stats.thirdPartyCount++;
            if (stats.riskCounts[classification] !== undefined) {
              stats.riskCounts[classification]++;
            }
          }

          sendResponse({ stats });
        } catch (e) {
          sendResponse({ error: e.message });
        }
      }
      else if (message.type === 'CLEAN_COOKIES') {
        const hashes = message.identityHashes || [];
        const domains = new Set();
        let removedCount = 0;

        for (const hash of hashes) {
          const record = state.identityMap.get(hash);
          if (!record) continue;

          const removal = await removeCookieRecord(record, hash);
          if (!removal?.success) continue;
          state.identityMap.delete(hash);
          domains.add(record.etld);
          removedCount++;
        }

        triggerStateSave();

        if (removedCount > 0) {
          await queueHistoryEvent({
            identityHash: `bulk_deleted:${Date.now()}`,
            timestamp: Date.now(),
            action: 'bulk_deleted',
            cookiesRemoved: removedCount,
            domainsAffected: domains.size,
            lastSeen: Date.now(),
            isIncognito: false
          }, false);
        }

        sendResponse({ success: true, removedCount });
      }
else if (message.type === 'GET_COOKIE_INVENTORY') {
  const stores = await browser.cookies.getAllCookieStores();
  const cookieLists = await Promise.all(
    stores.map(async store => {
      try {
        return await browser.cookies.getAll({
          storeId: store.id,
          partitionKey: {}
        });
      } catch (error) {
        console.warn(
          `Could not retrieve cookies from store ${store.id} with partitionKey:`,
          error
        );
        return await browser.cookies.getAll({
          storeId: store.id
        });
      }
    })
  );

  const cookies = cookieLists.flat();
  sendResponse({ cookies });
}
      else if (message.type === 'REMOVE_MANAGED_COOKIE') {
        const cookie = message.cookie;
        if (!cookie || !cookie.name || !cookie.domain) {
          sendResponse({ error: 'A valid cookie identity is required.' });
          return;
        }
        const result = await removeCookieRecord(cookie, await createIdentityHash(cookie));
        sendResponse(result?.success
          ? { success: true }
          : { error: result?.reason || 'Firefox did not confirm removal.' });
      }
      else if (message.type === 'SET_MANAGED_COOKIE') {
        const input = message.cookie;
        if (!input || !input.url || !input.name || typeof input.value !== 'string') {
          sendResponse({ error: 'URL, cookie name and value are required.' });
          return;
        }
        const details = {
          url: input.url,
          name: input.name,
          value: input.value,
          path: input.path || '/',
          secure: !!input.secure,
          httpOnly: !!input.httpOnly,
          sameSite: input.sameSite || 'unspecified'
        };
        if (input.domain) details.domain = input.domain;
        if (input.expirationDate) details.expirationDate = Number(input.expirationDate);
        if (input.storeId) details.storeId = input.storeId;
        if (input.firstPartyDomain !== undefined) details.firstPartyDomain = input.firstPartyDomain;
        if (input.partitionKey) details.partitionKey = input.partitionKey;
        try {
          const result = await browser.cookies.set(details);
          sendResponse(result ? { success: true, cookie: result } : { error: 'Firefox did not create or update the cookie.' });
        } catch (e) {
          sendResponse({ error: e.message || 'Unable to create or update cookie.' });
        }
      }
      else if (message.type === 'GET_SETTINGS') {
        const settings = await storage.getSettings();
        sendResponse({ settings });
      }
      else if (message.type === 'UPDATE_SETTINGS') {
        await storage.updateSettings(message.settings);
        sendResponse({ success: true });
      }
      else if (message.type === 'CLEAR_HISTORY') {
        await storage.clearHistory();
        sendResponse({ success: true });
      }
      else if (message.type === 'EXPORT_DATA') {
        const data = await storage.exportData(message.includeValues);
        sendResponse({ data });
      }
      else if (message.type === 'TRIGGER_TEST_NOTIFICATION') {
        const testDomain = 'tracker-test-site.com';
        
        scheduleNotification(testDomain);
        
        const testHash = "test-notification-hash";
        const testEvent = {
          identityHash: testHash,
          timestamp: Date.now(),
          action: 'added',
          name: 'TEST_TRACKER_COOKIE',
          domain: testDomain,
          etld: testDomain,
          riskLevel: 'high',
          isThirdParty: true,
          isPartitioned: false,
          changeCount: 1,
          lastSeen: Date.now(),
          storeId: '0',
          isIncognito: false
        };
        
        state.identityMap.set(testHash, testEvent);
        storageQueue.push(testEvent);
        
        const alarm = await browser.alarms.get(STORAGE_ALARM_NAME);
        if (!alarm) {
          browser.alarms.create(STORAGE_ALARM_NAME, { delayInMinutes: 0.05 });
        }

        sendResponse({ success: true });
        return true;
      }
    } catch (e) {
      sendResponse({ error: e.message });
    }
  })();
  return true;
});