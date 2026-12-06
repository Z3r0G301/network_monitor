/*
 * Estado y renderizado del panel.
 *
 * El backend entrega snapshots JSON; este módulo reconcilia esos snapshots con
 * nodos DOM estables. Esa decisión evita perder foco, selección, borradores y
 * apertura del historial cuando llega un nuevo polling.
 */

const state = {
  agentId: currentAgentContext().agentId,
  payload: null,
  fetchedAt: 0,
  cards: new Map(),
  ipam: new Map(),
  drafts: new Map(),
  expanded: new Map(),
  query: '',
  autoCompletion: null,
  suggestionQuery: null,
  suggestionIndex: -1,
  previewSuggestion: null,
  searchFocused: false,
  querySession: null,
  dismissedContext: null,
  composing: false,
  lastValidQuery: {query:'', ast:null},
  editingDescriptions: new Set(),
  settings: {timeZone:'UTC'},
  showDetails: localStorage.getItem('soc-monitor-show-details') === 'true',
  selectedScopeId: readAgentScopePreference(localStorage, currentAgentContext().agentId, currentAgentContext().scopeId),
  refreshGeneration: 0,
  refreshController: null,
};

const hostKey = host => host.host_id || host.identity_key;

/** Convierte segundos a una etiqueta corta legible. */
const elapsed = seconds => {
  if (seconds < 60) return `${Math.max(0, Math.floor(seconds))} s`;
  const minutes = Math.floor(seconds / 60), hours = Math.floor(minutes / 60);
  if (hours) return `${hours} h ${minutes % 60} min`;
  return `${minutes} min ${Math.floor(seconds % 60)} s`;
};

/** Escapa texto antes de interpolarlo en fragmentos HTML. */
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/** Adaptadores del motor compartido para el render del panel. */
// parseQuery(query) is implemented by query-engine.js and kept as a shared contract.
const parseQuery = query => window.SocQuery.parseQuery(query);
const matchesHost = (host, query) => window.SocQuery.matchesHost(host, query);
const SEARCH_PLACEHOLDER = 'Buscar IP, MAC, descripción, estado, método o evento…';
const SETTINGS_KEY = 'soc-monitor-settings-v1';

/** Carga preferencias visuales locales sin modificar la configuración del monitor. */
function loadSettings() {
  try {
    const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}');
    if (['UTC', 'auto', 'America/Santiago'].includes(saved.timeZone)) state.settings.timeZone = saved.timeZone;
  } catch (_) { /* almacenamiento bloqueado o corrupto: usar UTC seguro */ }
  const select = document.querySelector('#time-zone');
  if (select) select.value = state.settings.timeZone;
}

/** Formatea instantes absolutos en la zona elegida sin alterar el dato UTC. */
function formatTimestamp(iso) {
  if (!iso) return '—';
  const timeZone = state.settings.timeZone === 'auto' ? undefined : state.settings.timeZone;
  try {
    return new Intl.DateTimeFormat('es-CL', {dateStyle:'short', timeStyle:'medium', timeZone}).format(new Date(iso));
  } catch (_) { return iso; }
}

/** Oculta el placeholder nativo cuando el editor ya tiene contexto visual. */
function syncSearchPlaceholder(input, menuVisible = false, ghostText = '') {
  if (!input) return;
  input.placeholder = !input.value && !menuVisible && !ghostText ? SEARCH_PLACEHOLDER : '';
}

/** Reemplaza solo el token actual para previsualizar una sugerencia. */
function applySuggestion(value, suggestion) {
  const {context} = currentSuggestionCandidates(value);
  if (!context || context.disabled) return value;
  return value.slice(0, context.start) + suggestion + value.slice(context.end);
}

/** Conserva la capitalización escrita y solo agrega el sufijo fantasma. */
function ghostSuggestion(value, suggestion) {
  const {context} = currentSuggestionCandidates(value);
  return value.slice(0, context.start) + context.current + suggestion.slice(context.current.length) + value.slice(context.end);
}

/** Devuelve las opciones aplicables al token que está editando el operador. */
function currentSuggestionCandidates(value) {
  const input = document.querySelector('#search-input');
  const cursor = input.value === value ? input.selectionStart : value.length;
  const end = input.value === value ? input.selectionEnd : cursor;
  const key = JSON.stringify([value, cursor, end]);
  if (state.querySession?.key === key) return state.querySession;
  const context = window.SocQuery.completionContext(value, cursor, end);
  const current = context.current || '';
  const source = state.payload && !context.disabled && !context.literal ? suggestionSource(value, state.payload, context) : [];
  const candidates = source.filter(option => option.toLocaleLowerCase().startsWith(current.toLocaleLowerCase()) && option.toLocaleLowerCase() !== current.toLocaleLowerCase()).slice(0, 8);
  // Freeze candidates for this cursor/text session: polling may update hosts,
  // but must not change the option about to be accepted or its DOM identity.
  state.previewSuggestion = null;
  state.suggestionIndex = -1;
  state.querySession = {key, context, current, candidates};
  return state.querySession;
}

/** Calcula la query provisional tanto para fantasma único como para flecha activa. */
function provisionalQuery(value) {
  const input = document.querySelector('#search-input');
  const {candidates, key} = currentSuggestionCandidates(value);
  if (document.activeElement !== input || state.composing || state.dismissedContext === key) return value;
  const suggestion = state.previewSuggestion || (candidates.length === 1 ? candidates[0] : null);
  return suggestion ? applySuggestion(value, suggestion) : value;
}

/** Reúne sugerencias válidas desde el estado actual del monitor. */
function querySuggestions(payload) {
  const values = new Set(['ip:', 'mac:', 'status:', 'method:', 'description:', 'event:', 'icmp_status:', 'arp_status:', 'tcp_status:', 'status:UP', 'status:RETRYING', 'status:DOWN', 'icmp_status:UP', 'icmp_status:RETRYING', 'icmp_status:DOWN', 'arp_status:UP', 'arp_status:RETRYING', 'arp_status:DOWN', 'tcp_status:UP', 'tcp_status:RETRYING', 'tcp_status:DOWN', 'method:icmp', 'method:arp', 'method:tcp', 'event:retrying', 'event:restored']);
  (payload.hosts || []).forEach(host => {
    values.add(`ip:${host.ip}`);
    if (host.mac) values.add(`mac:${host.mac}`);
    if (host.description) values.add(`description:${JSON.stringify(host.description)}`);
    (host.methods || []).forEach(method => {
      values.add(`method:${method.name}`);
      if (method.target && method.name === 'tcp') values.add(`method:${method.name}:${method.target}`);
      if (method.name === 'tcp' && method.target) {
        // A known port may be queried in any state, including one with no
        // matches yet. Suggestions must not depend on its current result.
        window.SocQuery.STATES.forEach(status => values.add(`tcp_status:${method.target}:${status}`));
      }
    });
  });
  const preferred = ['ip:', 'mac:', 'status:', 'method:', 'description:', 'event:', 'icmp_status:', 'arp_status:', 'tcp_status:', 'status:UP', 'status:RETRYING', 'status:DOWN', 'icmp_status:UP', 'icmp_status:RETRYING', 'icmp_status:DOWN', 'arp_status:UP', 'arp_status:RETRYING', 'arp_status:DOWN', 'tcp_status:UP', 'tcp_status:RETRYING', 'tcp_status:DOWN'];
  return [...preferred.filter(value => values.has(value)), ...[...values].filter(value => !preferred.includes(value)).sort()];
}

/**
 * Devuelve sugerencias según el contexto léxico actual.
 * Los operadores solo se ofrecen al comenzar un token; los valores de campos
 * se mantienen disponibles después de escribir dos puntos.
 */
function suggestionSource(value, payload, context = window.SocQuery.completionContext(value)) {
  if (context.field) {
    const options = querySuggestions(payload).filter(option => option.startsWith(context.field + ':'));
    // Keep the general states before port-specific entries in the eight-row
    // menu; typing a port narrows that list before the display limit applies.
    if (context.field === 'tcp_status') options.sort((a, b) => a.split(':').length - b.split(':').length);
    return options;
  }
  const fields = window.SocQuery.FIELDS.map(field => field + ':');
  if (context.expectsOperand) return ['NOT', '(', ...fields];
  return ['AND', 'OR', ...(context.canClose ? [')'] : []), 'NOT', '(', ...fields];
}

/** Invalidate editing state on real edits/programmatic replacements, not polls. */
function resetQueryCompletion() {
  state.autoCompletion = null;
  state.querySession = null;
  state.suggestionQuery = null;
  state.suggestionIndex = -1;
  state.previewSuggestion = null;
  state.dismissedContext = null;
}

/** All acceptance paths use the same edit and reversible range. */
function acceptSuggestion(suggestion) {
  const input = document.querySelector('#search-input');
  const {context, candidates} = currentSuggestionCandidates(input.value);
  if (!candidates.includes(suggestion) || context.disabled) return;
  const text = suggestion;
  input.setRangeText(text, context.start, context.end, 'end');
  const end = context.start + text.length;
  const colon = text.indexOf(':');
  // Value completion reverses to the field prefix, as agreed. Completing a
  // field/operator reverses only its accepted suffix, preserving typed text.
  const start = context.field ? context.start + colon + 1 : context.start + context.current.length;
  resetQueryCompletion();
  state.autoCompletion = {start, end, value:input.value};
  state.query = input.value;
  input.focus({preventScroll:true});
  render();
}

function reverseCompletion(event) {
  const input = event.currentTarget, completion = state.autoCompletion;
  if (!completion || input.value !== completion.value || input.selectionStart !== completion.end || input.selectionEnd !== completion.end || event.cancelable === false || event.ctrlKey || event.metaKey || event.altKey || event.isComposing || state.composing) return false;
  event.preventDefault();
  input.setRangeText('', completion.start, completion.end, 'end');
  resetQueryCompletion();
  state.query = input.value;
  // Do not immediately suggest/reapply the value just removed by Backspace.
  state.dismissedContext = currentSuggestionCandidates(input.value).key;
  render();
  return true;
}

/** Resolve the effective filter without committing any ghost/arrow proposal. */
function queryView() {
  const visibleQuery = provisionalQuery(state.query);
  const actual = parseQuery(state.query);
  if (!actual.error) state.lastValidQuery = {query:state.query, ast:actual.ast};
  const proposed = visibleQuery === state.query ? actual : parseQuery(visibleQuery);
  return {
    ast:proposed.error ? state.lastValidQuery.ast : proposed.ast,
    message:proposed.error ? `Expresión incompleta o inválida: ${proposed.error}. Se conserva el último filtro válido.` : visibleQuery !== state.query ? `Vista previa: ${visibleQuery}` : ''
  };
}

/** Muestra en gris la única continuación posible del token actual. */
function renderQueryGhost() {
  const ghost = document.querySelector('#search-ghost');
  const menu = document.querySelector('#query-menu');
  const input = document.querySelector('#search-input');
  if (!ghost || !menu || !state.payload || document.activeElement !== input) {
    if (ghost) ghost.textContent = '';
    if (menu) menu.hidden = true;
    if (input) { input.setAttribute('aria-expanded', 'false'); input.removeAttribute('aria-activedescendant'); }
    syncSearchPlaceholder(input, false, '');
    return;
  }
  const {candidates, context, key} = currentSuggestionCandidates(input.value);
  if (state.composing || state.dismissedContext === key) { ghost.textContent = ''; menu.hidden = true; input.setAttribute('aria-expanded', 'false'); input.removeAttribute('aria-activedescendant'); syncSearchPlaceholder(input, false, ''); return; }
  const ghostSuggestionValue = state.previewSuggestion || (candidates.length === 1 ? candidates[0] : null);
  // The overlay cannot shift already typed text to the right of a middle edit.
  // Such edits keep their menu and live filter preview without overlapping text.
  ghost.textContent = ghostSuggestionValue && context.end === input.value.length && input.selectionStart === input.value.length ? ghostSuggestion(input.value, ghostSuggestionValue) : '';
  ghost.scrollLeft = input.scrollLeft;
  if (state.suggestionQuery !== key) {
    menu.replaceChildren(...candidates.slice(0, 8).map(value => {
      const option = document.createElement('button');
      option.type = 'button'; option.tabIndex = -1; option.id = `query-option-${candidates.indexOf(value)}`; option.className = 'query-option'; option.dataset.value = value; option.setAttribute('role', 'option'); option.textContent = value;
      return option;
    }));
    state.suggestionQuery = key;
  }
  [...menu.querySelectorAll('.query-option')].forEach((option, index) => {
    option.classList.toggle('active', index === state.suggestionIndex);
    option.setAttribute('aria-selected', index === state.suggestionIndex ? 'true' : 'false');
  });
  menu.hidden = candidates.length === 0;
  syncSearchPlaceholder(input, !menu.hidden, ghost.textContent);
  input.setAttribute('aria-expanded', String(!menu.hidden));
  const active = menu.children[state.suggestionIndex];
  if (active && !menu.hidden) input.setAttribute('aria-activedescendant', active.id);
  else input.removeAttribute('aria-activedescendant');
}

/** Renderiza una entrada del historial de eventos. */
function eventMarkup(event) {
  return `<div class="event"><b title="${esc(event.timestamp_iso)}">${esc(formatTimestamp(event.timestamp_iso))}</b><span class="${esc(event.new_status.toLowerCase())}">${esc(event.old_status || '—')} → ${esc(event.new_status)}</span><span>${esc(event.details)}</span>${event.latency_ms == null ? '' : `<span>${esc(event.latency_ms)} ms</span>`}</div>`;
}

/** Crea una tarjeta una sola vez; las actualizaciones posteriores la reutilizan. */
function createCard(host) {
  const card = document.createElement('article');
  card.dataset.identity = hostKey(host);
  card.innerHTML = '<div class="host-top"><div><div class="primary-label"></div><div class="network-identity"></div></div><span class="badge"></span></div><div class="method-rows"></div><div class="details"><span>Descripción: <b data-field="description"></b></span><span>Última actividad: <b data-field="activity"></b></span></div><div class="description-controls"><div class="description-edit"><button type="button">Editar descripción</button></div><form class="description-editor"><input maxlength="200" placeholder="Descripción del host" aria-label="Descripción del host"><button type="submit">Guardar</button></form></div><details><summary></summary><div class="history"></div></details>';
  card.querySelector('.description-editor').addEventListener('submit', saveDescription);
  const message = document.createElement('span');
  message.className = 'description-status'; message.setAttribute('role', 'status');
  const login = document.createElement('a');
  login.className = 'description-login'; login.href = '/settings'; login.target = '_blank'; login.rel = 'noopener'; login.hidden = true; login.textContent = 'Iniciar sesión';
  card.querySelector('.description-editor').append(message, login);
  card.querySelector('input').addEventListener('input', event => state.drafts.set(card.dataset.identity, event.target.value));
  card.querySelector('.description-edit button').addEventListener('click', () => {
    state.editingDescriptions.add(card.dataset.identity);
    updateDescriptionEditor(card, true);
    const input = card.querySelector('.description-editor input');
    input.focus({preventScroll:true});
    input.setSelectionRange(input.value.length, input.value.length);
  });
  card.querySelector('details').addEventListener('toggle', event => state.expanded.set(card.dataset.identity, event.target.open));
  return card;
}

/** Muestra solo el control apropiado: editar para descripciones existentes. */
function updateDescriptionEditor(card, hasDescription) {
  const editing = state.editingDescriptions.has(card.dataset.identity);
  const display = card.querySelector('.description-edit');
  const form = card.querySelector('.description-editor');
  display.hidden = !hasDescription || editing;
  form.hidden = hasDescription && !editing;
}

/** Actualiza una tarjeta sin sustituir el nodo ni sus controles interactivos. */
function updateCard(card, host, now) {
  const statusClass = host.status.toLowerCase();
  card.className = `host ${statusClass}${host.description ? ' described' : ''}`;
  card.querySelector('.primary-label').textContent = host.description || host.ip;
  card.querySelector('.network-identity').textContent = `IP ${host.ip}${host.mac ? ` · MAC ${host.mac}` : ' · MAC no observable'}`;
  const badge = card.querySelector('.badge');
  badge.className = `badge ${statusClass}`;
  badge.textContent = host.status;
  card.querySelector('.method-rows').innerHTML = (host.methods || []).map(method => {
    const label = `${method.name.toUpperCase()}${method.name === 'tcp' && method.target ? ':' + method.target : ''}`;
    const lastResponse = method.last_success_iso ? `${elapsed(now - Date.parse(method.last_success_iso) / 1000)} atrás` : 'nunca';
    const lastFailure = method.last_failure_iso ? `${elapsed(now - Date.parse(method.last_failure_iso) / 1000)} atrás` : 'nunca';
    return `<div class="method-row"><strong>${esc(label)} <span class="${method.status.toLowerCase()}">${esc(method.status)}</span></strong><span>Última respuesta: <b>${esc(lastResponse)}</b></span><span>Latencia: <b>${method.latency_ms == null ? '—' : esc(method.latency_ms) + ' ms'}</b></span><span>Último fallo: <b>${esc(lastFailure)}</b></span><span>Fallos seguidos: <b>${esc(method.fail_count)}</b></span></div>`;
  }).join('') || '<div class="muted">Métodos conocidos: ninguno</div>';
  card.querySelector('[data-field="description"]').textContent = host.description || 'sin descripción';
  card.querySelector('[data-field="activity"]').textContent = `${elapsed(now - host.last_activity)} atrás`;
  updateDescriptionEditor(card, Boolean(host.description));
  const input = card.querySelector('input');
  const draft = state.drafts.get(hostKey(host));
  if (document.activeElement !== input) input.value = draft ?? host.description ?? '';
  card.querySelector('summary').textContent = `Historial de este host (${(host.events || []).length})`;
  card.querySelector('details').open = state.showDetails || state.expanded.get(hostKey(host)) === true;
  card.querySelector('.history').innerHTML = (host.events || []).map(eventMarkup).join('') || '<div class="muted">Sin eventos</div>';
}

/** Convierte una red IPv4 CIDR en las direcciones que deben dibujarse en IPAM. */
function networkAddresses(cidr) {
  const match = String(cidr || '').match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!match) return [];
  const prefix = Number(match[5]);
  if (prefix < 16 || prefix > 32) return [];
  const octets = match.slice(1, 5).map(Number);
  const base = (((octets[0] << 24) >>> 0) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (base & mask) >>> 0;
  const count = Math.min(2 ** (32 - prefix), 4096);
  return Array.from({length: count}, (_, index) => {
    const value = (start + index) >>> 0;
    return `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
  });
}

/** Dibuja una celda por IP, incluyendo direcciones aún nunca observadas. */
function renderIpam(payload) {
  const network = payload.network || '192.0.2.0/24';
  document.querySelector('#network').textContent = network;
  document.querySelector('#ipam-network').textContent = network;
  const known = new Map((payload.hosts || []).map(host => [host.ip, host]));
  const addresses = networkAddresses(network);
  const grid = document.querySelector('#ipam-grid');
  if (!addresses.length) { grid.innerHTML = '<div class="empty">Segmento no compatible con la vista IPAM.</div>'; return; }
  grid.querySelector('.empty')?.remove();
  const orderedCells = addresses.map(ip => {
    const host = known.get(ip);
    const status = host ? host.status.toLowerCase() : 'unknown';
    const label = host?.description || (host ? host.status : 'Nunca visto');
    let cell = state.ipam.get(ip);
    if (!cell) { cell = document.createElement('button'); cell.dataset.ip = ip; state.ipam.set(ip, cell); }
    cell.className = `ipam-cell ${status}${host?.description ? ' described' : ''}`;
    cell.setAttribute('aria-label', `${ip} · ${label}`);
    cell.title = `${ip} · ${label}`;
    return cell;
  });
  const visible = new Set(addresses);
  state.ipam.forEach((cell, ip) => { if (!visible.has(ip)) { cell.remove(); state.ipam.delete(ip); } });
  const orderChanged = orderedCells.some((cell, index) => grid.children[index] !== cell);
  if (orderChanged) orderedCells.forEach(cell => grid.appendChild(cell));
}

/** Captura selección del editor antes de mover tarjetas. */
function captureFocus() {
  const input = document.activeElement;
  if (!input || !input.matches('.description-editor input')) return null;
  return { identity: input.closest('.host').dataset.identity, start: input.selectionStart, end: input.selectionEnd, direction: input.selectionDirection };
}

/** Restaura foco y cursor después de reconciliar el DOM. */
function restoreFocus(snapshot) {
  if (!snapshot) return;
  const card = state.cards.get(snapshot.identity), input = card?.querySelector('.description-editor input');
  if (!input) return;
  input.focus({preventScroll:true});
  const start = Math.min(snapshot.start ?? input.value.length, input.value.length);
  const end = Math.min(snapshot.end ?? start, input.value.length);
  input.setSelectionRange(start, end, snapshot.direction || 'none');
}

/** Filtra, actualiza y ordena tarjetas sin recrear controles existentes. */
function render() {
  if (!state.payload) return;
  const focus = captureFocus();
  const now = Date.now() / 1000;
  const allHosts = state.payload.hosts;
  // Parse once per render, not once per host. Invalid/incomplete edits retain
  // the last valid actual query; a preview never commits that baseline.
  const {ast, message} = queryView();
  const hosts = allHosts.filter(host => window.SocQuery.evaluate(host, ast));
  const queryStatus = document.querySelector('#query-status');
  queryStatus.textContent = message;
  renderIpam(state.payload);
  renderQueryGhost();
  document.querySelector('#total').textContent = allHosts.length;
  document.querySelector('#up').textContent = allHosts.filter(h => h.status === 'UP').length;
  document.querySelector('#retrying').textContent = allHosts.filter(h => h.status === 'RETRYING').length;
  document.querySelector('#down').textContent = allHosts.filter(h => h.status === 'DOWN').length;
  document.querySelector('#filtered').textContent = hosts.length;
  document.querySelector('#refresh-age').textContent = `${elapsed(now - state.fetchedAt)} atrás`;
  const root = document.querySelector('#hosts');
  if (!hosts.length) {
    state.cards.forEach(card => card.remove());
    root.innerHTML = allHosts.length ? '<div class="empty">No hay coincidencias para la búsqueda.</div>' : '<div class="empty">Aún no hay hosts que hayan respondido ICMP.</div>';
    return;
  }
  root.querySelector('.empty')?.remove();
  const visible = new Set(hosts.map(hostKey));
  state.cards.forEach((card, identity) => { if (!visible.has(identity)) { card.remove(); state.cards.delete(identity); } });
  const orderedCards = hosts.map(host => {
    const identity = hostKey(host);
    let card = state.cards.get(identity);
    if (!card) { card = createCard(host); state.cards.set(identity, card); }
    updateCard(card, host, now);
    return card;
  });
  const orderChanged = orderedCards.some((card, index) => root.children[index] !== card);
  if (orderChanged) orderedCards.forEach(card => root.appendChild(card));
  restoreFocus(focus);
}

/** Guarda una descripción usando la identidad estable del host. */
async function saveDescription(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const identity = form.closest('.host').dataset.identity;
  const button = form.querySelector('button'), input = form.querySelector('input');
  const status = form.querySelector('.description-status'), login = form.querySelector('.description-login');
  const description = input.value;
  state.drafts.set(identity, description);
  status.textContent = ''; login.hidden = true;
  button.disabled = true;
  try {
    const sessionResponse = await fetch('/api/auth/session', {cache:'no-store'});
    if (!sessionResponse.ok) throw new Error('Autenticación no disponible.');
    const session = await sessionResponse.json();
    if (!session.authenticated) {
      status.textContent = 'Requiere sesión administrativa; el borrador se conserva.';
      login.hidden = false;
      return;
    }
    const response = await fetch(`/api/hosts/${encodeURIComponent(identity)}/description`, {method:'PUT', headers:{'Content-Type':'application/json', 'X-CSRF-Token':session.csrf_token}, body:JSON.stringify({description})});
    if (response.status === 401 || response.status === 403) {
      status.textContent = 'Sesión o permisos no válidos; el borrador se conserva.';
      login.hidden = false;
      return;
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    if (input.value === description) {
      state.drafts.delete(identity);
      state.editingDescriptions.delete(identity);
      status.textContent = 'Descripción guardada.';
    } else {
      state.drafts.set(identity, input.value);
      status.textContent = 'Guardado; hay cambios pendientes.';
    }
    await refresh();
  } catch (error) {
    status.textContent = `No se pudo guardar: ${error.message}`;
  } finally { button.disabled = false; }
}

/** Obtiene el snapshot backend y dispara una reconciliación de la vista. */
async function refresh() {
  const generation = ++state.refreshGeneration;
  state.refreshController?.abort();
  const controller = state.refreshController = new AbortController();
  try {
    const query = state.selectedScopeId ? `?scope_id=${encodeURIComponent(state.selectedScopeId)}` : '';
    const response = await fetch(`/api/agents/${encodeURIComponent(state.agentId)}/state${query}`, {cache:'no-store', signal:controller.signal});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    if (generation !== state.refreshGeneration) return;
    state.payload = payload;
    state.selectedScopeId = payload.selected_scope_id || state.selectedScopeId;
    if (state.selectedScopeId) saveAgentScopePreference(localStorage, state.agentId, state.selectedScopeId);
    const selector = document.querySelector('#scope-select');
    if (selector && Array.isArray(payload.scopes)) {
      selector.replaceChildren(...payload.scopes.map(scope => {
        const option = document.createElement('option'); option.value = scope.id;
        option.textContent = `${scope.name} · ${scope.cidr}`; return option;
      }));
      selector.value = state.selectedScopeId || '';
    }
    state.fetchedAt = Date.now() / 1000;
    render();
  } catch (error) {
    if (error.name === 'AbortError' || generation !== state.refreshGeneration) return;
    document.querySelector('#hosts').innerHTML = `<div class="empty">No se puede conectar con el monitor: ${esc(error.message)}</div>`;
  }
}

/* Los controles globales se conectan una sola vez al cargar el módulo. */
document.querySelector('#search-input').addEventListener('input', event => {
  resetQueryCompletion();
  state.query = event.target.value;
  render();
});
document.querySelector('#search-input').addEventListener('focus', () => { state.searchFocused = true; state.dismissedContext = null; render(); });
document.querySelector('#search-input').addEventListener('blur', () => {
  state.searchFocused = false;
  resetQueryCompletion();
  state.dismissedContext = currentSuggestionCandidates(state.query).key;
  render();
});
// Cursor moves are edits to the completion context even if text is unchanged.
function queryCursorChanged() {
  const input = document.querySelector('#search-input');
  const key = JSON.stringify([input.value, input.selectionStart, input.selectionEnd]);
  if (state.querySession?.key === key) return;
  resetQueryCompletion();
  render();
}
['click', 'select', 'keyup'].forEach(type => document.querySelector('#search-input').addEventListener(type, queryCursorChanged));
document.addEventListener('selectionchange', () => {
  if (document.activeElement === document.querySelector('#search-input')) queryCursorChanged();
});
document.querySelector('#search-input').addEventListener('compositionstart', () => {
  state.composing = true;
  resetQueryCompletion();
  renderQueryGhost();
});
document.querySelector('#search-input').addEventListener('compositionend', event => {
  state.composing = false;
  resetQueryCompletion();
  state.query = event.target.value;
  render();
});
document.querySelector('#query-menu').addEventListener('mousedown', event => {
  const option = event.target.closest('.query-option');
  if (!option || event.currentTarget.hidden) return;
  // Keep DOM focus in the input while choosing from its popup.
  event.preventDefault();
  acceptSuggestion(option.dataset.value);
});
document.querySelector('#search-input').addEventListener('keydown', event => {
  if (event.isComposing || state.composing || event.keyCode === 229) return;
  const menu = document.querySelector('#query-menu');
  const session = currentSuggestionCandidates(event.currentTarget.value);
  if (event.key === 'Escape') {
    event.preventDefault();
    state.previewSuggestion = null;
    state.suggestionIndex = -1;
    state.autoCompletion = null;
    state.dismissedContext = session.key;
    render();
    return;
  }
  const options = !menu.hidden ? session.candidates : [];
  if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && options.length) {
    event.preventDefault();
    const direction = event.key === 'ArrowDown' ? 1 : -1;
    state.suggestionIndex = state.suggestionIndex < 0 ? (direction > 0 ? 0 : options.length - 1) : (state.suggestionIndex + direction + options.length) % options.length;
    state.previewSuggestion = options[state.suggestionIndex];
    render();
    return;
  }
  if (event.key === 'Backspace' && !event.shiftKey && reverseCompletion(event)) return;
  if (event.key !== 'Tab' && event.key !== 'Enter') return;
  if (event.key === 'Tab' && (event.shiftKey || event.ctrlKey || event.metaKey || event.altKey)) {
    event.preventDefault();
    return;
  }
  const accepted = options[state.suggestionIndex] || (options.length === 1 ? options[0] : null);
  if (!accepted) {
    if (event.key === 'Tab') event.preventDefault();
    return;
  }
  event.preventDefault();
  acceptSuggestion(accepted);
});
document.querySelector('#search-input').addEventListener('beforeinput', event => {
  if (event.inputType === 'deleteContentBackward') reverseCompletion(event);
});
document.querySelector('#search-form').addEventListener('submit', event => event.preventDefault());
document.querySelector('#scope-select')?.addEventListener('change', event => {
  state.selectedScopeId = event.currentTarget.value || null;
  saveAgentScopePreference(localStorage, state.agentId, state.selectedScopeId);
  const url = new URL(window.location.href);
  if (state.selectedScopeId) url.searchParams.set('scope_id', state.selectedScopeId);
  else url.searchParams.delete('scope_id');
  window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`);
  const nav = document.querySelector('#agent-context-nav');
  if (nav && typeof buildAgentNavigation === 'function') nav.innerHTML = buildAgentNavigation(state.agentId, 'hosts', state.selectedScopeId);
  refresh();
});
document.querySelector('#clear-search').addEventListener('click', () => { const input = document.querySelector('#search-input'); resetQueryCompletion(); input.value = ''; state.query = ''; input.focus({preventScroll:true}); render(); });
document.querySelector('#ipam-grid').addEventListener('click', event => {
  const cell = event.target.closest('.ipam-cell');
  if (!cell) return;
  const host = state.payload?.hosts.find(candidate => candidate.ip === cell.dataset.ip);
  if (!host) return;
  const input = document.querySelector('#search-input');
  resetQueryCompletion();
  input.value = `ip:${cell.dataset.ip}`;
  input.setSelectionRange(input.value.length, input.value.length);
  state.query = input.value;
  render();
  const card = state.cards.get(hostKey(host));
  if (!card) return;
  card.classList.add('ipam-focus');
  card.scrollIntoView({behavior:'smooth', block:'center'});
  setTimeout(() => card.classList.remove('ipam-focus'), 1200);
});
const detailsToggle = document.querySelector('#details-toggle');
detailsToggle.checked = state.showDetails;
detailsToggle.addEventListener('change', event => { state.showDetails = event.target.checked; if (!state.showDetails) state.expanded.clear(); localStorage.setItem('soc-monitor-show-details', state.showDetails); render(); });

loadSettings();
refresh();
setInterval(refresh, 5000);
setInterval(render, 1000);

