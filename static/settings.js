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
    document.querySelector('#setting-network').textContent = Array.isArray(config.scopes) && config.scopes.length
      ? config.scopes.map(scope => `${scope.name} (${scope.cidr})`).join(' · ')
      : (config.network || '—');
    document.querySelector('#setting-interface').textContent = Array.isArray(config.scopes) && config.scopes.length
      ? [...new Set(config.scopes.map(scope => scope.interface).filter(Boolean))].join(', ') || 'Automática'
      : (config.interface || '—');
    document.querySelector('#setting-polling').textContent = Array.isArray(config.scopes) && config.scopes.length
      ? config.scopes.map(scope => `${scope.name}: ${scope.probe_profile?.interval_seconds ?? '—'} s / ${scope.probe_profile?.timeout_seconds ?? '—'} s`).join(' · ')
      : `${config.interval_seconds ?? '—'} s / ${config.timeout_seconds ?? '—'} s`;
    document.querySelector('#setting-workers').textContent = `${config.global_workers ?? config.workers ?? '—'} globales`;
    const methods=Array.isArray(config.scopes) ? [...new Set(config.scopes.flatMap(scope=>scope.methods || []))] : ['icmp','arp','tcp'];
    const ports=Array.isArray(config.scopes) ? [...new Set(config.scopes.flatMap(scope=>scope.probe_profile?.tcp_ports || []))] : (config.tcp_ports || []);
    document.querySelector('#setting-methods').textContent = `${methods.map(method=>method.toUpperCase()).join(' · ')}${ports.length ? ` (${ports.join(', ')})` : ''}`;
    document.querySelector('#setting-retention').textContent = `${config.retention_seconds ?? '—'} s`;
    document.querySelector('#setting-storage').textContent = `${config.timestamp_storage || 'UTC'} · epochs`;
    const available = renderAdministration(config.administration);
    document.querySelector('#settings-status').textContent = available ? 'Configuración efectiva cargada. Los cambios de redes se administran en Agentes.' : 'Configuración efectiva cargada; diagnóstico administrativo no disponible. Los cambios de redes se administran en Agentes.';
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
loadSettings();
loadSession().catch(() => { document.querySelector('#auth-state').textContent = 'No disponible'; });
loadMonitorConfig();
setInterval(renderCurrentTime, 1000);
