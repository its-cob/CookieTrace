import { getCookieInsights, decodeFlags, getLifespanText, getChurnText } from '../lib/cookieInsights.js';

const $ = (id) => document.getElementById(id);
let inventory = [];
let filtered = [];
let editingCookie = null;
let containerNames = {};

document.addEventListener('DOMContentLoaded', async () => {
  $('refresh').addEventListener('click', loadCookies);
  $('search').addEventListener('input', render);
  $('storeFilter').addEventListener('change', render);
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
  await loadCookies();
});

async function send(message) {
  return browser.runtime.sendMessage(message);
}

async function loadCookies() {
  $('status').textContent = 'Loading cookies…';
  try {
    const response = await send({ type: 'GET_COOKIE_INVENTORY' });
    if (response.error) throw new Error(response.error);
    inventory = response.cookies || [];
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
  filtered = inventory.filter(c => (!store || c.storeId === store) &&
    (!query || `${c.name} ${c.domain} ${c.path}`.toLowerCase().includes(query)));
  const list = $('cookieList');
  list.replaceChildren();
  const limit = 500;
  for (const cookie of filtered.slice(0, limit)) {
    const row = document.createElement('article');
    row.className = 'cookie';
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
    const flags = [cookie.secure ? 'Secure' : 'Not Secure', cookie.httpOnly ? 'HttpOnly' : 'Script-accessible', `SameSite: ${cookie.sameSite || 'unspecified'}`, cookie.partitionKey ? 'Partitioned' : 'Unpartitioned', `Store: ${getStoreLabel(cookie.storeId)}`];
    meta.textContent = flags.join(' · ');
    info.append(name, domain, meta);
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
    row.append(info, actions);
    list.append(row);
  }
  $('limitNotice').hidden = filtered.length <= limit;
  $('limitNotice').textContent = `Showing the first ${limit} of ${filtered.length.toLocaleString()} matching cookies. Refine your search to see others.`;
}


async function openDetails(cookie) {
  const content = $('detailsContent');
  content.replaceChildren();
  $('details').hidden = false;
  // Enrich the browser cookie-store record with CookieTrace's live monitoring
  // record when an exact identity match is available.
  let enriched = { ...cookie };
  try {
    const live = await send({ type: 'GET_COOKIES' });
    const match = (live.cookies || []).find(item => item.name === cookie.name &&
      item.domain === cookie.domain && item.path === cookie.path &&
      (item.storeId || '') === (enriched.storeId || '') &&
      JSON.stringify(item.partitionKey || null) === JSON.stringify(enriched.partitionKey || null) &&
      (item.firstPartyDomain ?? '') === (enriched.firstPartyDomain ?? ''));
    if (match) enriched = { ...cookie, ...match };
  } catch (error) {
    console.warn('Could not enrich cookie details with monitoring context:', error);
  }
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
  if (!confirm(`Delete "${cookie.name}" from ${cookie.domain}? This may sign you out or reset site preferences.`)) return;
  try {
    const response = await send({ type: 'REMOVE_MANAGED_COOKIE', cookie });
    if (response.error) throw new Error(response.error);
    await loadCookies();
    $('status').textContent = `Deleted ${cookie.name}.`;
  } catch (error) {
    $('status').textContent = `Deletion failed: ${error.message}`;
  }
}
