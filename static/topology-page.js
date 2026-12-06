const TOPOLOGY_SHOW_UNOBSERVED_KEY = 'soc-topology-show-unobserved';
const topologyContext = currentAgentContext();
const topologyState = {agentId:topologyContext.agentId, payload:null, fetchedAt:0, probes:new Map(), seenEvents:new Set(), telemetryConnected:false, showUnobserved:false, selectedScopeId:readAgentScopePreference(localStorage,topologyContext.agentId,topologyContext.scopeId), refreshGeneration:0, refreshController:null, stream:null, streamScopeId:null};
let topologyAnimationFrame = null;

/** Carga una preferencia visual local; nunca modifica el alcance del agente. */
function loadTopologyPreference() {
  try { topologyState.showUnobserved = localStorage.getItem(TOPOLOGY_SHOW_UNOBSERVED_KEY) === 'true'; } catch (_) { topologyState.showUnobserved = false; }
  const toggle = document.querySelector('#topology-show-unobserved');
  if (toggle) toggle.checked = topologyState.showUnobserved;
}

/** Aplica el selector local y redibuja sin esperar el siguiente polling. */
function bindTopologyPreference() {
  const toggle = document.querySelector('#topology-show-unobserved');
  if (!toggle) return;
  toggle.addEventListener('change', event => {
    topologyState.showUnobserved = Boolean(event.currentTarget.checked);
    try { localStorage.setItem(TOPOLOGY_SHOW_UNOBSERVED_KEY, String(topologyState.showUnobserved)); } catch (_) { /* la vista sigue siendo utilizable sin storage */ }
    renderTopology();
  });
}
function mergeProbe(event) {
  if (topologyState.selectedScopeId && event.scope_id && event.scope_id !== topologyState.selectedScopeId) return;
  if (event.event_id != null) {
    if (topologyState.seenEvents.has(event.event_id)) return;
    topologyState.seenEvents.add(event.event_id);
    if (topologyState.seenEvents.size > 2048) topologyState.seenEvents.delete(topologyState.seenEvents.values().next().value);
  }
  const probeId = event.probe_id || event.event_id;
  const previous = topologyState.probes.get(probeId) || {};
  const receivedAt = Date.now() / 1000;
  const finished = event.finished_at != null || event.type === 'probe_finished';
  // A delayed `probe_started` must never erase an already observed result.
  // Snapshots and SSE can describe the same lifecycle with different IDs.
  if (previous.received_finished_at != null && !finished) return;
  topologyState.probes.set(probeId, {
    ...previous, ...event,
    received_started_at: previous.received_started_at || receivedAt,
    received_finished_at: finished ? previous.received_finished_at || receivedAt : null,
    // Pending probes remain visible until their actual result arrives.
    expires_at: finished ? previous.expires_at || receivedAt + 2 : null,
  });
  requestTopologyRender();
}
function pruneProbes(now = Date.now() / 1000) {
  topologyState.probes.forEach((probe, id) => {
    if (probe.received_finished_at != null && probe.expires_at != null && now >= Number(probe.expires_at)) topologyState.probes.delete(id);
  });
}
/** Opens one scoped SSE connection and closes the prior scope before swapping. */
function connectProbeStream() {
  if (typeof EventSource === 'undefined') return;
  const scopeId = topologyState.selectedScopeId;
  if (topologyState.stream && topologyState.streamScopeId === scopeId) return;
  topologyState.stream?.close();
  const query = new URLSearchParams({agent_id:topologyState.agentId});
  if (scopeId) query.set('scope_id',scopeId);
  const stream = topologyState.stream = new EventSource(`/api/probes/stream?${query}`);
  topologyState.streamScopeId = scopeId;
  stream.onopen = () => {
    if (topologyState.stream === stream) topologyState.telemetryConnected = true;
  };
  const onProbe = event => { try { mergeProbe(JSON.parse(event.data)); } catch (_) {} };
  stream.addEventListener('probe_started', onProbe);
  stream.addEventListener('probe_finished', onProbe);
  stream.onmessage = onProbe;
  stream.onerror = () => {
    if (topologyState.stream === stream) topologyState.telemetryConnected = false;
  };
}
async function refreshTopology() {
  const generation = ++topologyState.refreshGeneration;
  topologyState.refreshController?.abort();
  const controller = topologyState.refreshController = new AbortController();
  try {
    const query = topologyState.selectedScopeId ? `?scope_id=${encodeURIComponent(topologyState.selectedScopeId)}` : '';
    const response = await fetch(`/api/agents/${encodeURIComponent(topologyState.agentId)}/state${query}`, {cache:'no-store', signal:controller.signal});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    if (generation !== topologyState.refreshGeneration) return;
    topologyState.payload = payload;
    topologyState.selectedScopeId = topologyState.payload.selected_scope_id || null;
    if (topologyState.selectedScopeId) {
      topologyState.probes.forEach((probe,id) => { if (probe.scope_id && probe.scope_id !== topologyState.selectedScopeId) topologyState.probes.delete(id); });
    }
    if (topologyState.selectedScopeId) saveAgentScopePreference(localStorage,topologyState.agentId,topologyState.selectedScopeId);
    syncAgentScopeContext(topologyState.agentId,'topology',topologyState.selectedScopeId);
    connectProbeStream();
    const selector = document.querySelector('#topology-scope-select');
    if (selector && Array.isArray(payload.scopes)) {
      selector.replaceChildren(...payload.scopes.map(scope => {
        const option = document.createElement('option'); option.value = scope.id;
        option.textContent = `${scope.name} · ${scope.cidr}`; return option;
      }));
      selector.value = topologyState.selectedScopeId || '';
    }
    (topologyState.payload.agent?.recent_probes || []).forEach(probe => {
      const key = probe.probe_id || `${probe.ip}:${probe.method}:${probe.target}`;
      mergeProbe({...probe, event_id:`snapshot:${key}:${probe.finished_at || probe.started_at}`});
    });
    topologyState.payload.agent = {...(topologyState.payload.agent || {}), connection:'UP', recent_probes:[...topologyState.probes.values()]};
    topologyState.fetchedAt = Date.now() / 1000;
    topologyState.telemetryConnected = true;
    requestTopologyRender();
  } catch (error) {
    if (error.name === 'AbortError' || generation !== topologyState.refreshGeneration) return;
    const status = document.querySelector('[data-topology-status]');
    topologyState.telemetryConnected = false;
    if (topologyState.payload) topologyState.payload.agent = {...(topologyState.payload.agent || {}), connection:'DOWN'};
    if (status) status.textContent = `Agente sin conexión · ${error.message}`;
    renderTopology();
  }
}
function renderTopology() {
  const container = document.querySelector('#topology-canvas');
  if (!container) return;
  pruneProbes();
  const payload = topologyState.payload || {agent:{heartbeat_at:null}, hosts:[]};
  payload.agent = {...(payload.agent || {}), recent_probes:[...topologyState.probes.values()]};
  window.SocTopology.render(container, payload, Date.now() / 1000, {showUnobserved:topologyState.showUnobserved});
  const activity = document.querySelector('#topology-activity');
  if (activity) {
    activity.replaceChildren(...[...topologyState.probes.values()].slice(-8).map(probe => {
      const item = document.createElement('li');
      const target = probe.method === 'tcp' ? `${probe.ip}:${probe.target}` : probe.ip;
      item.textContent = `${probe.method.toUpperCase()} ${target} · ${probe.received_finished_at == null ? 'en espera' : probe.success ? 'respuesta' : 'sin respuesta'}`;
      return item;
    }));
  }
}
function requestTopologyRender() {
  if (topologyAnimationFrame != null) return;
  const schedule = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : callback => setTimeout(callback, 16);
  const frame = () => {
    topologyAnimationFrame = null;
    renderTopology();
    if (topologyState.probes.size) requestTopologyRender();
  };
  topologyAnimationFrame = schedule(frame);
}
loadTopologyPreference();
bindTopologyPreference();
document.querySelector('#topology-scope-select')?.addEventListener('change', event => {
  topologyState.selectedScopeId = event.currentTarget.value || null;
  saveAgentScopePreference(localStorage,topologyState.agentId,topologyState.selectedScopeId);
  syncAgentScopeContext(topologyState.agentId,'topology',topologyState.selectedScopeId);
  topologyState.probes.clear(); topologyState.seenEvents.clear();
  connectProbeStream();
  refreshTopology();
});
refreshTopology();
setInterval(refreshTopology, 5000);
