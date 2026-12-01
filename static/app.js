const $ = id => document.getElementById(id);
let tokens = [];
let currentAlerts = [];
const date = value => new Date(value).toLocaleString();
function cell(row, value) { const td = document.createElement('td'); td.textContent = value; row.appendChild(td); return td; }
function error(message) { $('message').textContent = message; }
async function api(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) throw new Error(`Request failed (${response.status}). Please try again.`);
  return response.json();
}
function renderTokens() {
  const filtered = tokens.filter(t => $('filter').value === 'all' || (t.revoked_at ? 'revoked' : 'active') === $('filter').value);
  $('tokens').replaceChildren(); $('no-tokens').hidden = filtered.length > 0;
  for (const token of filtered) {
    const row = document.createElement('tr');
    cell(row, token.name); cell(row, token.location); cell(row, date(token.created_at));
    const status = cell(row, ''); const badge = document.createElement('span'); badge.className = 'status' + (token.revoked_at ? ' revoked' : ''); badge.textContent = token.revoked_at ? 'Revoked' : 'Active'; status.appendChild(badge);
    const actions = cell(row, '');
    if (!token.revoked_at) { const button = document.createElement('button'); button.className = 'action'; button.textContent = 'Revoke'; button.addEventListener('click', async () => { if (!confirm(`Revoke ${token.name}? It will still trigger alerts if used.`)) return; try { await api(`/tokens/${token.id}/revoke`, {method: 'POST'}); await refresh(); } catch (e) { error(e.message); } }); actions.appendChild(button); }
    $('tokens').appendChild(row);
  }
}
function renderAlerts() {
  const query = $('alert-search').value.trim().toLowerCase();
  const filtered = currentAlerts.filter(a => [a.name, a.location, a.source_ip].some(value => value.toLowerCase().includes(query)));
  $('alerts').replaceChildren(); $('no-alerts').hidden = filtered.length > 0;
  $('no-alerts').textContent = query ? 'No alerts match your search.' : 'No alerts yet.';
  for (const alert of filtered) { const row = document.createElement('tr'); cell(row, alert.name); cell(row, alert.location); cell(row, date(alert.attempted_at)); cell(row, alert.source_ip); $('alerts').appendChild(row); }
}
async function refresh() {
  try {
    const [newTokens, alerts] = await Promise.all([api('/tokens'), api('/alerts')]); tokens = newTokens;
    $('total').textContent = tokens.length; $('active').textContent = tokens.filter(t => !t.revoked_at).length; $('alert-count').textContent = alerts.length; $('alerts-badge').textContent = alerts.length; $('tab-count').textContent = alerts.length;
    currentAlerts = alerts; renderTokens(); renderAlerts();
    error('');
  } catch (e) { error(e.message); }
}
$('create-form').addEventListener('submit', async e => {
  e.preventDefault();
  try { const result = await api('/tokens', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name:$('name').value, location:$('location').value})}); $('new-token').textContent = result.token; $('generated').hidden = false; e.target.reset(); await refresh(); } catch (err) { error(err.message); }
});
$('test-form').addEventListener('submit', async e => {
  e.preventDefault();
  try { const response = await fetch('/use', {method:'POST', headers:{Authorization:'Bearer ' + $('test-token').value.trim()}}); if (response.status !== 401) throw new Error('Unexpected response from API.'); e.target.reset(); $('alerts-panel').open = true; await refresh(); showView('activity'); } catch (err) { error(err.message); }
});
$('copy').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('new-token').textContent); $('copy').textContent = 'Copied'; setTimeout(() => $('copy').textContent = 'Copy', 2000); } catch { error('Copy failed. Select and copy the key manually.'); } });
$('alert-search').addEventListener('input', renderAlerts); $('refresh').addEventListener('click', refresh); $('filter').addEventListener('change', renderTokens); refresh();

function showView(view) {
  const activity = view === 'activity';
  $('setup-view').hidden = activity;
  $('activity-view').hidden = !activity;
  $('setup-tab').classList.toggle('active', !activity);
  $('activity-tab').classList.toggle('active', activity);
  for (const [id, selected] of [['setup-tab', !activity], ['activity-tab', activity]]) {
    if (selected) $(id).setAttribute('aria-current', 'page');
    else $(id).removeAttribute('aria-current');
  }
  if (activity) refresh();
}
$('setup-tab').addEventListener('click', () => showView('setup'));
$('activity-tab').addEventListener('click', () => showView('activity'));
