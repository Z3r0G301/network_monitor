/* Página independiente de preferencias y configuración efectiva. */
const SETTINGS_KEY = 'soc-monitor-settings-v1';
const settingsState = {timeZone:'UTC', administration:null, runtime:null};
let csrfToken = null;

function loadSettings() {
  try {
    const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}');
    if (['UTC', 'auto', 'America/Santiago'].includes(saved.timeZone)) settingsState.timeZone = saved.timeZone;
  } catch (_) { /* fallback seguro a UTC */ }
  const select = document.querySelector('#time-zone');
  select.value = settingsState.timeZone;
  select.addEventListener('change', event => {
    settingsState.timeZone = ['UTC', 'auto', 'America/Santiago'].includes(event.target.value) ? event.target.value : 'UTC';
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settingsState)); } catch (_) { /* preferencia efímera */ }
    renderCurrentTime();
    renderAdministration(settingsState.administration);
  });
  renderCurrentTime();
}

function formatTimestamp(date) {
  if (date == null || date === '') return '—';
  const instant = date instanceof Date ? date : new Date(date);
  if (!Number.isFinite(instant.getTime())) return '—';
  const timeZone = settingsState.timeZone === 'auto' ? undefined : settingsState.timeZone;
  try { return new Intl.DateTimeFormat('es-CL', {dateStyle:'full', timeStyle:'medium', timeZone}).format(instant); }
  catch (_) { return instant.toISOString(); }
}

function renderCurrentTime() { document.querySelector('#current-time').textContent = formatTimestamp(new Date()); }

function renderAdministration(admin) {
  settingsState.administration = admin || null;
  if (!admin || !admin.available) {
    for (const id of ['setting-schema', 'setting-desired-revision', 'setting-applied-revision', 'setting-last-event']) document.querySelector('#' + id).textContent = '—';
    document.querySelector('#setting-admin-status').textContent = 'No disponible';
    document.querySelector('#setting-runtime-match').textContent = 'No verificable';
    return false;
  }
  document.querySelector('#setting-schema').textContent = admin.schema_version ?? '—';
  document.querySelector('#setting-desired-revision').textContent = admin.desired_revision ?? '—';
  document.querySelector('#setting-applied-revision').textContent = admin.applied_revision ?? '—';
  document.querySelector('#setting-admin-status').textContent = admin.status || '—';
  document.querySelector('#setting-runtime-match').textContent = admin.runtime_matches_applied === true ? 'Sí' : admin.runtime_matches_applied === false ? 'No' : 'No verificable';
  document.querySelector('#setting-last-event').textContent = admin.last_event ? `${admin.last_event.action} · ${formatTimestamp(admin.last_event.timestamp_iso)}` : 'Sin eventos';
  return true;
}

async function loadMonitorConfig() {
  try {
    const response = await fetch('/api/config', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const config = await response.json();
    settingsState.runtime = config;
    const editor = document.querySelector('#scopes-editor');
    if (editor && document.activeElement !== editor && Array.isArray(config.scopes)) {
      editor.value = JSON.stringify({scopes:config.scopes, global_workers:config.global_workers, retention_seconds:config.retention_seconds}, null, 2);
    }
    document.querySelector('#setting-network').textContent = config.network || '—';
    document.querySelector('#setting-interface').textContent = config.interface || '—';
    document.querySelector('#setting-polling').textContent = `${config.interval_seconds ?? '—'} s / ${config.timeout_seconds ?? '—'} s`;
    document.querySelector('#setting-workers').textContent = `${config.workers ?? '—'} globales / presencia ${Math.max(0, (config.discovery_workers ?? 0) - (config.tcp_discovery_workers ?? 0))} / TCP ${config.tcp_discovery_workers ?? '—'}`;
    document.querySelector('#setting-methods').textContent = `ICMP · ARP · TCP (${(config.tcp_ports || []).join(', ')})`;
    document.querySelector('#setting-retention').textContent = `${config.retention_seconds ?? '—'} s`;
    document.querySelector('#setting-storage').textContent = `${config.timestamp_storage || 'UTC'} · epochs`;
    const available = renderAdministration(config.administration);
    document.querySelector('#settings-status').textContent = available ? 'Configuración efectiva cargada; cambios operativos están bloqueados en esta fase.' : 'Configuración efectiva cargada; estado administrativo no disponible.';
  } catch (error) {
    renderAdministration(null);
    document.querySelector('#settings-status').textContent = `No se puede cargar la configuración: ${error.message}`;
  }
}

async function loadSession() {
  csrfToken = null;
  const form = document.querySelector('#login-form'), logout = document.querySelector('#logout-button');
  form.hidden = true; logout.hidden = true;
  try {
    const response = await fetch('/api/auth/session', {cache:'no-store'});
    if (!response.ok) throw new Error('authentication unavailable');
    const session = await response.json();
    if (session.authenticated) { csrfToken = session.csrf_token; logout.hidden = false; document.querySelector('#auth-state').textContent = 'Sesión activa'; }
    else if (session.configured) { form.hidden = false; document.querySelector('#auth-state').textContent = 'Requiere autenticación'; }
    else { document.querySelector('#auth-state').textContent = 'Cuenta no configurada; créala desde la consola local.'; }
  } catch (_) { document.querySelector('#auth-state').textContent = 'Autenticación no disponible'; }
}

document.querySelector('#login-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = document.querySelector('#login-submit'), password = document.querySelector('#login-password');
  if (button.disabled) return;
  button.disabled = true;
  try {
    const response = await fetch('/api/auth/login', {method:'POST', headers:{'Content-Type':'application/json', 'X-Requested-With':'SOC-Settings'}, body:JSON.stringify({username:document.querySelector('#login-user').value.trim(), password:password.value})});
    const result = await response.json();
    document.querySelector('#auth-status').textContent = response.ok ? 'Sesión iniciada.' : (result.error || 'No se pudo iniciar sesión.');
    if (response.ok) await loadSession();
  } catch (_) { document.querySelector('#auth-status').textContent = 'No se pudo contactar con la autenticación.'; }
  finally { password.value = ''; button.disabled = false; }
});
document.querySelector('#logout-button').addEventListener('click', async () => {
  const button = document.querySelector('#logout-button');
  button.disabled = true;
  try {
    const response = await fetch('/api/auth/logout', {method:'POST', headers:{'X-CSRF-Token':csrfToken}});
    if (!response.ok) throw new Error('logout failed');
    csrfToken = null;
    document.querySelector('#auth-status').textContent = 'Sesión cerrada.';
    await loadSession();
  } catch (_) { document.querySelector('#auth-status').textContent = 'No se pudo confirmar el cierre; vuelve a intentarlo.'; }
  finally { button.disabled = false; }
});
document.querySelector('#scopes-save').addEventListener('click', async () => {
  const button = document.querySelector('#scopes-save'), status = document.querySelector('#scopes-status');
  button.disabled = true; status.textContent = '';
  try {
    if (!csrfToken) throw new Error('Inicia sesión para aplicar cambios.');
    const payload = JSON.parse(document.querySelector('#scopes-editor').value);
    const response = await fetch('/api/config/scopes', {method:'PUT', headers:{'Content-Type':'application/json','X-CSRF-Token':csrfToken}, body:JSON.stringify(payload)});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || result.code || `HTTP ${response.status}`);
    status.textContent = `Revisión ${result.revision} aplicada.`;
    await loadMonitorConfig();
  } catch (error) { status.textContent = `No se aplicó: ${error.message}`; }
  finally { button.disabled = false; }
});

loadSettings();
loadSession().catch(() => { document.querySelector('#auth-state').textContent = 'No disponible'; });
loadMonitorConfig();
setInterval(renderCurrentTime, 1000);
