import { getCookieInsights, getPlainLanguageExplanation, decodeFlags, getLifespanText, getChurnText } from '../lib/cookieInsights.js';
import { createIdentityHash } from '../lib/utils.js';

const $ = (id) => document.getElementById(id);
let inventory = [];
let filtered = [];
let editingCookie = null;
let containerNames = {};
let monitoringRecords = [];
let blockedCookieRules = {};
const selectedCookies = new Map();
const selectedBlockedRules = new Map();

document.addEventListener('DOMContentLoaded', async () => {
  $('refresh').addEventListener('click', loadCookies);
  $('search').addEventListener('input', render);
  $('storeFilter').addEventListener('change', render);
  $('sortBy').addEventListener('change', render);
  for (const id of ['riskFilter', 'typeFilter', 'secureFilter', 'httpOnlyFilter', 'partitionFilter']) $(id).addEventListener('change', render);
  $('newCookie').addEventListener('click', () => openEditor(null));
  $('closeEditor').addEventListener('click', closeEditor);
  $('closeDetails').addEventListener('click', closeDetails);
  $('closeDetailsFooter').addEventListener('click', closeDetails);
  $('cancelEditor').addEventListener('click', closeEditor);
  $('revealValue').addEventListener('click', () => {
    const field = $('value');
    field.type = field.type === 'password' ? 'text' : 'password';
    $('revealValue').textContent = field.type === 'password' ? 'Show' : 'Hide';
  });
  $('cookieForm').addEventListener('submit', saveCookie);
  $('selectAllMatching').addEventListener('click', selectAllMatching);
  $('clearSelection').addEventListener('click', clearSelection);
  $('bulkDelete').addEventListener('click', () => runBulkAction('delete'));
  $('bulkBlock').addEventListener('click', () => runBulkAction('block'));
  $('bulkUnblock').addEventListener('click', () => runBulkAction('unblock'));
  $('selectAllBlocked').addEventListener('click', selectAllBlocked);
  $('clearBlockedSelection').addEventListener('click', clearBlockedSelection);
  $('bulkUnblockRules').addEventListener('click', runBulkUnblockRules);
  await loadCookies();
});


function showConfirm({ title, message, confirmLabel = 'Confirm', danger = false }) {
  const previousFocus = document.activeElement;
  const overlay = $('confirmation');
  const confirmButton = $('confirmAction');
  const cancelButton = $('cancelConfirmation');
  $('confirmationTitle').textContent = title;
  $('confirmationMessage').textContent = message;
  confirmButton.textContent = confirmLabel;
  confirmButton.className = danger ? 'danger' : 'primary';
  overlay.hidden = false;
  confirmButton.focus();

  return new Promise(resolve => {
    let settled = false;
    const finish = accepted => {
      if (settled) return;
      settled = true;
      overlay.hidden = true;
      confirmButton.removeEventListener('click', accept);
      cancelButton.removeEventListener('click', cancel);
      overlay.removeEventListener('click', backdrop);
      document.removeEventListener('keydown', keydown);
      if (previousFocus instanceof HTMLElement) previousFocus.focus();
      resolve(accepted);
    };
    const accept = () => finish(true);
    const cancel = () => finish(false);
    const backdrop = event => {
      if (event.target === overlay) finish(false);
    };
    const keydown = event => {
      if (event.key === 'Escape') {
        event.preventDefault();
        finish(false);
      } else if (event.key === 'Tab') {
        const active = document.activeElement;
        if (event.shiftKey && active === cancelButton) {
          event.preventDefault();
          confirmButton.focus();
        } else if (!event.shiftKey && active === confirmButton) {
          event.preventDefault();
          cancelButton.focus();
        }
      }
    };
    confirmButton.addEventListener('click', accept);
    cancelButton.addEventListener('click', cancel);
    overlay.addEventListener('click', backdrop);
    document.addEventListener('keydown', keydown);
  });
}

async function send(message) {
  return browser.runtime.sendMessage(message);
}

async function loadCookies() {
  $('status').textContent = 'Loading cookies…';
  try {
    const response = await send({ type: 'GET_COOKIE_INVENTORY' });
    if (response.error) throw new Error(response.error);
    inventory = await Promise.all((response.cookies || []).map(async cookie => ({
      ...cookie,
      identityHash: await createIdentityHash(cookie)
    })));
    const currentHashes = new Set(inventory.map(cookie => cookie.identityHash));
    for (const hash of selectedCookies.keys()) {
      if (!currentHashes.has(hash)) selectedCookies.delete(hash);
    }
    try {
      const blocked = await send({ type: 'GET_BLOCKED_COOKIES' });
      blockedCookieRules = blocked.rules || {};
    const currentRuleHashes = new Set(Object.keys(blockedCookieRules));
    for (const hash of selectedBlockedRules.keys()) {
      if (!currentRuleHashes.has(hash)) selectedBlockedRules.delete(hash);
    }
    } catch (ruleError) {
      console.warn('Could not load cookie blocking rules:', ruleError);
      blockedCookieRules = {};
    }
    try {
      const monitored = await send({ type: 'GET_COOKIES' });
      monitoringRecords = monitored.cookies || [];
    } catch (monitorError) {
      console.warn('Could not load CookieTrace monitoring records:', monitorError);
      monitoringRecords = [];
    }
    enrichInventory();
    await loadContainerNames();
    populateStores();
    render();
    $('status').textContent = `${inventory.length.toLocaleString()} cookies found in this Firefox profile.`;
  } catch (error) {
    $('status').textContent = `Unable to load cookies: ${error.message}`;
  }
}

async function loadContainerNames() {
  try {
    const identities = await browser.contextualIdentities.query({});
    containerNames = Object.fromEntries(
      identities.map(identity => [identity.cookieStoreId, identity.name])
    );
  } catch (error) {
    console.warn('Could not load Firefox container names:', error);
    containerNames = {};
  }
}

function getStoreLabel(storeId) {
  if (!storeId || storeId === 'firefox-default' || storeId === '0') return 'Default';
  if (storeId.startsWith('firefox-container-')) {
    return containerNames[storeId] || storeId;
  }
  if (storeId.startsWith('firefox-private-')) return 'Private Browsing';
  return containerNames[storeId] || storeId;
}

function cookieIdentityMatches(record, cookie) {
  return record.name === cookie.name && record.domain === cookie.domain && record.path === cookie.path &&
    (record.storeId || '') === (cookie.storeId || '') &&
    JSON.stringify(record.partitionKey || null) === JSON.stringify(cookie.partitionKey || null) &&
    (record.firstPartyDomain ?? '') === (cookie.firstPartyDomain ?? '');
}
function enrichInventory() {
  inventory = inventory.map(cookie => ({
    ...cookie,
    cookieTrace: monitoringRecords.find(record => cookieIdentityMatches(record, cookie)) || null
  }));
}
function getObservationInfo(cookie) {
  const record = cookie.cookieTrace;
  if (!record) return { first: 'Not observed', lastChange: 'Not observed', changes: 'Not observed' };
  const hydrated = record.action === 'hydrated';
  return {
    first: record.timestamp ? new Date(record.timestamp).toLocaleString() : 'Not observed',
    lastChange: hydrated ? 'No change event recorded' : new Date(record.lastSeen || record.timestamp).toLocaleString(),
    changes: hydrated ? '0 (present at startup)' : String(Math.max(1, Number(record.changeCount) || 1))
  };
}
function getRiskLevel(cookie) {
  return cookie.cookieTrace?.riskLevel || getCookieInsights(cookie).privacyThreat || 'unknown';
}

function populateStores() {
  const select = $('storeFilter');
  const current = select.value;
  const stores = [...new Set([
    'firefox-default',
    ...Object.keys(containerNames),
    ...inventory.map(cookie => cookie.storeId).filter(Boolean)
  ])].sort((a, b) => getStoreLabel(a).localeCompare(getStoreLabel(b)));
  select.replaceChildren(new Option('All containers / stores', ''));
  for (const store of stores) select.add(new Option(getStoreLabel(store), store));
  select.value = stores.includes(current) ? current : '';
}

function render() {
  const query = $('search').value.trim().toLowerCase();
  const store = $('storeFilter').value;
  const risk = $('riskFilter').value;
  const type = $('typeFilter').value;
  const secure = $('secureFilter').value;
  const httpOnly = $('httpOnlyFilter').value;
  const partition = $('partitionFilter').value;

  filtered = inventory.filter(c => {
    const searchable = `${c.name} ${c.domain} ${c.path} ${getStoreLabel(c.storeId)}`.toLowerCase();
    return (!store || c.storeId === store) && (!query || searchable.includes(query)) &&
      (!risk || getRiskLevel(c) === risk) &&
      (!type || (type === 'session' ? !!c.session : !c.session)) &&
      (!secure || (secure === 'yes' ? !!c.secure : !c.secure)) &&
      (!httpOnly || (httpOnly === 'yes' ? !!c.httpOnly : !c.httpOnly)) &&
      (!partition || (partition === 'yes' ? !!c.partitionKey : !c.partitionKey));
  });

  const sortBy = $('sortBy').value;
  const firstSeen = c => c.cookieTrace?.timestamp || 0;
  const lastChange = c => c.cookieTrace?.action === 'hydrated' ? 0 : (c.cookieTrace?.lastSeen || c.cookieTrace?.timestamp || 0);
  const changeCount = c => c.cookieTrace?.action === 'hydrated' ? 0 : (Number(c.cookieTrace?.changeCount) || 0);
  filtered.sort((a, b) => {
    switch (sortBy) {
      case 'first-oldest': return firstSeen(a) - firstSeen(b);
      case 'first-newest': return firstSeen(b) - firstSeen(a);
      case 'changed-newest': return lastChange(b) - lastChange(a);
      case 'changes-most': return changeCount(b) - changeCount(a);
      case 'expiry-soonest': return (a.expirationDate || Number.MAX_SAFE_INTEGER) - (b.expirationDate || Number.MAX_SAFE_INTEGER);
      case 'expiry-latest': return (b.expirationDate || 0) - (a.expirationDate || 0);
      case 'domain': return (a.domain || '').localeCompare(b.domain || '') || (a.name || '').localeCompare(b.name || '');
      case 'container': return getStoreLabel(a.storeId).localeCompare(getStoreLabel(b.storeId)) || (a.name || '').localeCompare(b.name || '');
      default: return (a.name || '').localeCompare(b.name || '');
    }
  });

  const list = $('cookieList');
  list.replaceChildren();
  const limit = 500;
  for (const cookie of filtered.slice(0, limit)) {
    const row = document.createElement('article');
    row.className = 'cookie';
    const select = document.createElement('input');
    select.type = 'checkbox';
    select.className = 'cookie-select';
    select.checked = selectedCookies.has(cookie.identityHash);
    select.setAttribute('aria-label', `Select ${cookie.name} from ${getStoreLabel(cookie.storeId)}`);
    select.addEventListener('change', () => {
      if (select.checked) selectedCookies.set(cookie.identityHash, cookie);
      else selectedCookies.delete(cookie.identityHash);
      updateSelectionUI();
    });
    const info = document.createElement('div');
    info.className = 'cookie-info';
    const name = document.createElement('div');
    name.className = 'cookie-name';
    name.textContent = cookie.name || '(unnamed)';
    const domain = document.createElement('div');
    domain.className = 'cookie-domain';
    domain.textContent = `${cookie.domain}${cookie.path || '/'}`;
    const meta = document.createElement('div');
    meta.className = 'cookie-meta';
    meta.textContent = [cookie.secure ? 'Secure' : 'Not Secure', cookie.httpOnly ? 'HttpOnly' : 'Script-accessible',
      `SameSite: ${cookie.sameSite || 'unspecified'}`, cookie.partitionKey ? 'Partitioned' : 'Unpartitioned',
      `Container: ${getStoreLabel(cookie.storeId)}`].join(' · ');
    const observation = getObservationInfo(cookie);
    const dates = document.createElement('div');
    dates.className = 'cookie-observations';
    dates.textContent = `First detected: ${observation.first} · Last change detected: ${observation.lastChange} · Changes observed: ${observation.changes} · Expires: ${cookie.expirationDate ? new Date(cookie.expirationDate * 1000).toLocaleString() : 'Session'}`;
    info.append(name, domain, meta, dates);
    const actions = document.createElement('div');
    actions.className = 'cookie-actions';
    const edit = document.createElement('button');
    edit.className = 'secondary';
    edit.textContent = 'Edit';
    edit.addEventListener('click', () => openEditor(cookie));
    const details = document.createElement('button');
    details.className = 'secondary';
    details.textContent = 'Details';
    details.addEventListener('click', () => openDetails(cookie));
    const remove = document.createElement('button');
    remove.className = 'danger';
    remove.textContent = 'Delete';
    remove.addEventListener('click', () => deleteCookie(cookie));
    actions.append(details, edit, remove);
    row.append(select, info, actions);
    list.append(row);
  }
  updateSelectionUI();
  renderBlockedRules();
  $('limitNotice').hidden = filtered.length <= limit;
  $('limitNotice').textContent = `Showing the first ${limit} of ${filtered.length.toLocaleString()} matching cookies. Refine your filters to see others.`;
}


function renderBlockedRules() {
  const section = $('blockedRulesSection');
  const list = $('blockedRulesList');
  const query = $('search').value.trim().toLowerCase();
  const store = $('storeFilter').value;
  const rules = Object.entries(blockedCookieRules || {}).map(([identityHash, rule]) => ({
    ...rule,
    identityHash,
    storeId: rule.storeId || 'firefox-default'
  })).filter(rule => {
    const searchable = `${rule.name || '(unnamed)'} ${rule.domain || ''} ${rule.path || '/'} ${getStoreLabel(rule.storeId)}`.toLowerCase();
    return (!store || rule.storeId === store) && (!query || searchable.includes(query));
  }).sort((a, b) => (a.domain || '').localeCompare(b.domain || '') || (a.name || '').localeCompare(b.name || ''));

  list.replaceChildren();
  section.hidden = Object.keys(blockedCookieRules || {}).length === 0;
  $('blockedRulesCount').textContent = `${rules.length.toLocaleString()} blocked rule${rules.length === 1 ? '' : 's'}${rules.length !== Object.keys(blockedCookieRules || {}).length ? ' matching filters' : ''}`;
  for (const rule of rules) {
    const row = document.createElement('article');
    row.className = 'cookie blocked-rule';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.className = 'cookie-select';
    checkbox.checked = selectedBlockedRules.has(rule.identityHash);
    checkbox.setAttribute('aria-label', `Select blocked rule ${rule.name} from ${getStoreLabel(rule.storeId)}`);
    checkbox.addEventListener('change', () => {
      if (checkbox.checked) selectedBlockedRules.set(rule.identityHash, rule);
      else selectedBlockedRules.delete(rule.identityHash);
      updateBlockedRulesUI();
    });
    const info = document.createElement('div');
    info.className = 'cookie-info';
    const name = document.createElement('div');
    name.className = 'cookie-name';
    name.textContent = rule.name || '(unnamed)';
    const domain = document.createElement('div');
    domain.className = 'cookie-domain';
    domain.textContent = `${rule.domain || '(unknown domain)'}${rule.path || '/'}`;
    const meta = document.createElement('div');
    meta.className = 'cookie-meta';
    const expiryLabel = Number.isFinite(rule.expiresAt)
      ? new Date(rule.expiresAt).toLocaleString()
      : 'Never expires';
    meta.textContent = `Container: ${getStoreLabel(rule.storeId)} · Expires: ${expiryLabel}`;
    info.append(name, domain, meta);
    const actions = document.createElement('div');
    actions.className = 'cookie-actions';
    const unblock = document.createElement('button');
    unblock.className = 'secondary';
    unblock.textContent = 'Unblock';
    unblock.addEventListener('click', () => unblockSavedRule(rule));
    actions.append(unblock);
    row.append(checkbox, info, actions);
    list.append(row);
  }
  updateBlockedRulesUI();
}

function updateBlockedRulesUI() {
  const count = selectedBlockedRules.size;
  $('blockedBulkToolbar').hidden = Object.keys(blockedCookieRules || {}).length === 0;
  $('blockedSelectedCount').textContent = `${count.toLocaleString()} blocked rule${count === 1 ? '' : 's'} selected`;
  $('selectAllBlocked').disabled = count >= $('blockedRulesList').querySelectorAll('.blocked-rule').length;
  $('clearBlockedSelection').disabled = count === 0;
  $('bulkUnblockRules').disabled = count === 0;
}

function selectAllBlocked() {
  const query = $('search').value.trim().toLowerCase();
  const store = $('storeFilter').value;
  for (const [identityHash, rule] of Object.entries(blockedCookieRules || {})) {
    const storeId = rule.storeId || 'firefox-default';
    const searchable = `${rule.name || '(unnamed)'} ${rule.domain || ''} ${rule.path || '/'} ${getStoreLabel(storeId)}`.toLowerCase();
    if ((!store || storeId === store) && (!query || searchable.includes(query))) {
      selectedBlockedRules.set(identityHash, { ...rule, identityHash, storeId });
    }
  }
  renderBlockedRules();
}

function clearBlockedSelection() {
  selectedBlockedRules.clear();
  renderBlockedRules();
}

async function unblockSavedRule(rule) {
  if (!await showConfirm({
    title: 'Remove blocking rule?',
    message: `Remove the blocking rule for "${rule.name || '(unnamed)'}" on ${rule.domain || '(unknown domain)'}? This will not recreate the cookie.`,
    confirmLabel: 'Remove rule',
    danger: true
  })) return;
  try {
    const response = await send({ type: 'UNBLOCK_COOKIE', identityHash: rule.identityHash, storeId: rule.storeId || 'firefox-default' });
    if (response?.error) throw new Error(response.error);
    delete blockedCookieRules[rule.identityHash];
    selectedBlockedRules.delete(rule.identityHash);
    renderBlockedRules();
    $('status').textContent = `Removed the blocking rule for ${rule.name || '(unnamed)'}.`;
  } catch (error) {
    $('status').textContent = `Could not remove blocking rule: ${error.message}`;
  }
}

async function runBulkUnblockRules() {
  const rules = [...selectedBlockedRules.values()];
  if (!rules.length) return;
  const counts = new Map();
  for (const rule of rules) {
    const label = getStoreLabel(rule.storeId || 'firefox-default');
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  const breakdown = [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([name, count]) => `  • ${name}: ${count}`).join('\n');
  if (!await showConfirm({
    title: 'Unblock selected rules',
    message: `Remove ${rules.length} blocking rule${rules.length === 1 ? '' : 's'} across ${counts.size} container/store(s):\n${breakdown}\n\nThis will not recreate the cookies. Continue?`,
    confirmLabel: 'Unblock rules',
    danger: true
  })) return;
  let succeeded = 0;
  const failures = [];
  for (const rule of rules) {
    try {
      const response = await send({ type: 'UNBLOCK_COOKIE', identityHash: rule.identityHash, storeId: rule.storeId || 'firefox-default' });
      if (response?.error) throw new Error(response.error);
      delete blockedCookieRules[rule.identityHash];
      succeeded++;
    } catch (error) {
      failures.push(`${rule.name || '(unnamed)'} (${rule.domain || 'unknown domain'}, ${getStoreLabel(rule.storeId || 'firefox-default')}): ${error.message}`);
    }
  }
  selectedBlockedRules.clear();
  renderBlockedRules();
  $('status').textContent = failures.length
    ? `Unblock complete: ${succeeded} of ${rules.length} succeeded. ${failures.length} failed: ${failures.slice(0, 5).join(' | ')}${failures.length > 5 ? ' | …' : ''}`
    : `Unblock complete: ${succeeded} of ${rules.length} blocking rules removed.`;
}

function updateSelectionUI() {
  const count = selectedCookies.size;
  $('bulkToolbar').hidden = filtered.length === 0;
  $('selectedCount').textContent = `${count.toLocaleString()} cookie${count === 1 ? '' : 's'} selected`;
  $('selectAllMatching').disabled = count >= filtered.length;
  for (const id of ['clearSelection', 'bulkDelete', 'bulkBlock', 'bulkUnblock']) $(id).disabled = count === 0;
}

function selectAllMatching() {
  for (const cookie of filtered) selectedCookies.set(cookie.identityHash, cookie);
  render();
}

function clearSelection() {
  selectedCookies.clear();
  render();
}

function getContainerBreakdown(cookies) {
  const counts = new Map();
  for (const cookie of cookies) {
    const label = getStoreLabel(cookie.storeId);
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([name, count]) => `  • ${name}: ${count}`)
    .join('\n');
}

async function runBulkAction(action) {
  const selected = [...selectedCookies.values()];
  if (!selected.length) return;

  const eligible = action === 'block'
    ? selected.filter(cookie => !blockedCookieRules[cookie.identityHash])
    : action === 'unblock'
      ? selected.filter(cookie => !!blockedCookieRules[cookie.identityHash])
      : selected;

  if (!eligible.length) {
    $('status').textContent = action === 'block'
      ? 'All selected cookies already have blocking rules.'
      : action === 'unblock'
        ? 'None of the selected cookies has an active blocking rule.'
        : 'No cookies selected.';
    return;
  }

  const actionLabel = action === 'delete' ? 'delete' : action === 'block' ? 'block' : 'unblock';
  const warning = action === 'delete'
    ? '\n\nDeleting cookies may sign you out or reset site preferences.'
    : action === 'block'
      ? '\n\nBlocking will create a rule and remove each existing cookie.'
      : '\n\nUnblocking removes the rules. It does not recreate deleted cookies.';
  const durationMs = action === 'block' ? (Number($('bulkBlockDuration').value) || null) : null;
  const durationLabel = durationMs ? ({
    3600000: '1 hour', 21600000: '6 hours', 86400000: '24 hours', 604800000: '7 days'
  }[durationMs] || 'temporary') : 'never expires';
  const prompt = `You are about to ${actionLabel} ${eligible.length} cookie${eligible.length === 1 ? '' : 's'} across ${new Set(eligible.map(c => c.storeId)).size} container/store(s):\n${getContainerBreakdown(eligible)}${action === 'block' ? `\n\nBlocking duration: ${durationLabel}.` : ''}${warning}\n\nContinue?`;
  if (!await showConfirm({
    title: `${actionLabel[0].toUpperCase() + actionLabel.slice(1)} selected cookies?`,
    message: prompt,
    confirmLabel: `${actionLabel[0].toUpperCase() + actionLabel.slice(1)} ${eligible.length}`,
    danger: action === 'delete' || action === 'unblock'
  })) return;

  let succeeded = 0;
  const failures = [];
  for (const cookie of eligible) {
    try {
      let response;
      if (action === 'delete') {
        response = await send({ type: 'REMOVE_MANAGED_COOKIE', cookie });
      } else if (action === 'block') {
        response = await send({ type: 'BLOCK_COOKIE', cookie, durationMs });
        if (!response.error) blockedCookieRules[cookie.identityHash] = response.rule || {
          name: cookie.name, domain: cookie.domain, path: cookie.path,
          storeId: cookie.storeId, firstPartyDomain: cookie.firstPartyDomain || '',
          partitionKey: cookie.partitionKey || null,
          timestamp: Date.now(),
          expiresAt: durationMs ? Date.now() + durationMs : null
        };
      } else {
        response = await send({
          type: 'UNBLOCK_COOKIE',
          identityHash: cookie.identityHash,
          storeId: cookie.storeId
        });
        if (!response.error) delete blockedCookieRules[cookie.identityHash];
      }
      if (response?.error) throw new Error(response.error);
      succeeded++;
    } catch (error) {
      failures.push(`${cookie.name} (${cookie.domain}, ${getStoreLabel(cookie.storeId)}): ${error.message}`);
    }
  }

  selectedCookies.clear();
  await loadCookies();
  const summary = `${actionLabel[0].toUpperCase() + actionLabel.slice(1)} complete: ${succeeded} of ${eligible.length} succeeded.`;
  $('status').textContent = failures.length
    ? `${summary} ${failures.length} failed: ${failures.slice(0, 5).join(' | ')}${failures.length > 5 ? ' | …' : ''}`
    : summary;
}

async function openDetails(cookie) {
  const content = $('detailsContent');
  content.replaceChildren();
  $('details').hidden = false;
  // Enrich the browser cookie-store record with CookieTrace's live monitoring
  // record when an exact identity match is available.
  const enriched = { ...cookie, ...(cookie.cookieTrace || {}) };
  const insights = getCookieInsights(enriched);
  const heading = document.createElement('div');
  heading.className = 'detail-summary';
  const title = document.createElement('h3');
  title.textContent = insights.displayName || enriched.name || '(unnamed cookie)';
  const technical = document.createElement('p');
  technical.textContent = `Technical name: ${enriched.name || '(unnamed)'}`;
  const owner = document.createElement('p');
  owner.textContent = `Domain: ${enriched.domain}${enriched.path || '/'}`;
  const purpose = document.createElement('p');
  purpose.textContent = insights.purpose || 'No purpose information available.';
  heading.append(title, technical, owner, purpose);
  content.append(heading);

  const explanation = getPlainLanguageExplanation(enriched);
  const plain = document.createElement('section');
  plain.className = 'detail-summary plain-explanation';
  const plainHeading = document.createElement('h3');
  plainHeading.textContent = 'In plain English';
  plain.appendChild(plainHeading);
  const plainTitle = document.createElement('p');
  plainTitle.textContent = explanation.title;
  plainTitle.style.fontWeight = '700';
  plain.appendChild(plainTitle);
  for (const [label, value] of [
    ['What it does', explanation.purpose],
    ['Information used', explanation.data],
    ['Tracking and privacy', explanation.tracking],
    ['How certain is this?', explanation.confidence],
  ]) {
    const item = document.createElement('p');
    const strong = document.createElement('strong');
    strong.textContent = label + ': ';
    item.append(strong, document.createTextNode(value));
    plain.appendChild(item);
  }
  if (explanation.sources?.length) {
    const sourceSection = document.createElement('div');
    sourceSection.className = 'cookie-source-references';
    const sourceHeading = document.createElement('h4');
    sourceHeading.textContent = 'Identification sources';
    sourceSection.appendChild(sourceHeading);
    explanation.sources.forEach(source => {
      const link = document.createElement('a');
      link.href = source.url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = source.name;
      sourceSection.appendChild(link);
    });
    if (explanation.lastReviewed) {
      const reviewed = document.createElement('p');
      reviewed.className = 'cookie-source-reviewed';
      reviewed.textContent = `Reviewed: ${explanation.lastReviewed}`;
      sourceSection.appendChild(reviewed);
    }
    plain.appendChild(sourceSection);
  }
  content.appendChild(plain);

  const impact = document.createElement('div');
  impact.className = 'details-grid';
  addDetail(impact, 'Category', insights.category);
  addDetail(impact, 'Privacy threat', insights.privacyThreat);
  addDetail(impact, 'Breakage impact', insights.breakageImpact);
  addDetail(impact, 'Lifespan', getLifespanText(enriched));
  addDetail(impact, 'Activity', getChurnText(enriched.changeCount));
  content.append(impact);

  const flagsHeading = document.createElement('h3');
  flagsHeading.textContent = 'Technical details';
  content.append(flagsHeading);
  const flags = document.createElement('div');
  flags.className = 'details-grid';
  addDetail(flags, 'Secure', enriched.secure ? 'Yes' : 'No');
  addDetail(flags, 'HttpOnly', enriched.httpOnly ? 'Yes' : 'No');
  addDetail(flags, 'SameSite', enriched.sameSite || 'Unspecified');
  addDetail(flags, 'Session cookie', enriched.session ? 'Yes' : 'No');
  addDetail(flags, 'Store / container', getStoreLabel(enriched.storeId));
  addDetail(flags, 'First-party domain', enriched.firstPartyDomain || 'Not provided');
  addDetail(flags, 'Partition key', enriched.partitionKey?.topLevelSite || 'Unpartitioned');
  addDetail(flags, 'Expires', enriched.expirationDate ? new Date(enriched.expirationDate * 1000).toLocaleString() : 'Session');
  content.append(flags);

  const decoded = decodeFlags(enriched) || [];
  if (decoded.length) {
    const list = document.createElement('ul');
    for (const flag of decoded) {
      const li = document.createElement('li');
      li.textContent = `${flag.label}: ${flag.implication}`;
      list.append(li);
    }
    content.append(list);
  }
  const context = enriched.originContext?.topLevelUrl || enriched.contextLabel || enriched.topLevelUrl || enriched.topLevelSiteUrl;
  addDetail(content, 'Origin context', context || 'Not available for this cookie in the monitoring history');
  if (enriched.originContext?.responseHost) addDetail(content, 'Set-Cookie response host', enriched.originContext.responseHost);
  if (typeof enriched.isThirdParty === 'boolean') addDetail(content, 'Context classification', enriched.isThirdParty ? 'Cross-site' : 'Same-site');
  $('details').hidden = false;
}

function addDetail(parent, label, value) {
  const item = document.createElement('div');
  item.className = 'detail-field';
  const key = document.createElement('span');
  key.textContent = label;
  const val = document.createElement('strong');
  val.textContent = value === undefined || value === null || value === '' ? 'Not available' : String(value);
  item.append(key, val);
  parent.append(item);
}

function closeDetails() { $('details').hidden = true; }

function openEditor(cookie) {
  editingCookie = cookie;
  $('editorTitle').textContent = cookie ? 'Edit cookie' : 'Add cookie';
  $('originalIndex').value = cookie ? String(inventory.indexOf(cookie)) : '';
  $('domain').value = cookie?.domain || '';
  $('path').value = cookie?.path || '/';
  $('name').value = cookie?.name || '';
  $('value').value = cookie?.value || '';
  $('secure').checked = !!cookie?.secure;
  $('httpOnly').checked = !!cookie?.httpOnly;
  $('sameSite').value = cookie?.sameSite || 'unspecified';
  $('expirationDate').value = cookie?.expirationDate ? String(Math.floor(cookie.expirationDate)) : '';
  $('topLevelSite').value = cookie?.partitionKey?.topLevelSite || '';
  $('storeId').value = cookie?.storeId || '';
  $('firstPartyDomain').value = cookie?.firstPartyDomain ?? '';
  $('formError').textContent = '';
  $('value').type = 'password';
  $('revealValue').textContent = 'Show';
  $('editor').hidden = false;
  $('domain').focus();
}

function closeEditor() {
  $('editor').hidden = true;
  $('cookieForm').reset();
  editingCookie = null;
}

function cookieUrl(domain, path, secure) {
  const host = domain.replace(/^\./, '');
  return `${secure ? 'https' : 'http'}://${host}${path.startsWith('/') ? path : `/${path}`}`;
}

async function saveCookie(event) {
  event.preventDefault();
  $('formError').textContent = '';
  const domain = $('domain').value.trim();
  const path = $('path').value.trim() || '/';
  const name = $('name').value;
  const value = $('value').value;
  if (!domain || !name) {
    $('formError').textContent = 'Domain, name and value are required.';
    return;
  }
  if (/[/\s]/.test(domain.replace(/^\./, ''))) {
    $('formError').textContent = 'Enter a hostname only, without a scheme or path.';
    return;
  }
  const secure = $('secure').checked;
  const details = {
    url: cookieUrl(domain, path, secure),
    domain,
    path,
    name,
    value,
    secure,
    httpOnly: $('httpOnly').checked,
    sameSite: $('sameSite').value
  };
  const expiry = $('expirationDate').value.trim();
  if (expiry) details.expirationDate = Number(expiry);
  const storeId = $('storeId').value.trim();
  if (storeId) details.storeId = storeId;
  const firstPartyDomain = $('firstPartyDomain').value.trim();
  details.firstPartyDomain = firstPartyDomain;
  const topLevelSite = $('topLevelSite').value.trim();
  if (topLevelSite) {
    details.partitionKey = editingCookie?.partitionKey?.topLevelSite === topLevelSite
      ? { ...editingCookie.partitionKey }
      : { topLevelSite };
  }

  try {
    const response = await send({ type: 'SET_MANAGED_COOKIE', cookie: details });
    if (response.error) throw new Error(response.error);
    if (editingCookie) {
      const changedIdentity = editingCookie.name !== name || editingCookie.domain !== domain || editingCookie.path !== path ||
        JSON.stringify(editingCookie.partitionKey || null) !== JSON.stringify(details.partitionKey || null) ||
        editingCookie.storeId !== (details.storeId || 'firefox-default') ||
        (editingCookie.firstPartyDomain ?? '') !== (details.firstPartyDomain ?? '');
      if (changedIdentity) {
        const removal = await send({ type: 'REMOVE_MANAGED_COOKIE', cookie: editingCookie });
        if (removal.error) {
          $('formError').textContent = 'New cookie saved, but the original could not be removed: ' + removal.error;
          await loadCookies();
          return;
        }
      }
    }
    closeEditor();
    await loadCookies();
    $('status').textContent = 'Cookie saved successfully.';
  } catch (error) {
    $('formError').textContent = error.message;
  }
}

async function deleteCookie(cookie) {
  if (!await showConfirm({
    title: 'Delete cookie?',
    message: `Delete "${cookie.name}" from ${cookie.domain}? This may sign you out or reset site preferences.`,
    confirmLabel: 'Delete cookie',
    danger: true
  })) return;
  try {
    const response = await send({ type: 'REMOVE_MANAGED_COOKIE', cookie });
    if (response.error) throw new Error(response.error);
    await loadCookies();
    $('status').textContent = `Deleted ${cookie.name}.`;
  } catch (error) {
    $('status').textContent = `Deletion failed: ${error.message}`;
  }
}
