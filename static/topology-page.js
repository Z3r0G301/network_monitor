const TOPOLOGY_SHOW_UNOBSERVED_KEY = 'soc-topology-show-unobserved';
const topologyState = {payload:null, fetchedAt:0, probes:new Map(), seenEvents:new Set(), telemetryConnected:false, showUnobserved:false};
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
async function refreshTopology() {
  try {
    const response = await fetch('/api/state', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    topologyState.payload = await response.json();
    (topologyState.payload.agent?.recent_probes || []).forEach(probe => {
      const key = probe.probe_id || `${probe.ip}:${probe.method}:${probe.target}`;
      mergeProbe({...probe, event_id:`snapshot:${key}:${probe.finished_at || probe.started_at}`});
    });
    topologyState.payload.agent = {...(topologyState.payload.agent || {}), connection:'UP', recent_probes:[...topologyState.probes.values()]};
    topologyState.fetchedAt = Date.now() / 1000;
    topologyState.telemetryConnected = true;
  requestTopologyRender();
  } catch (error) {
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
refreshTopology();
if (typeof EventSource !== 'undefined') {
  const stream = new EventSource('/api/probes/stream');
  stream.onopen = () => { topologyState.telemetryConnected = true; };
  const onProbe = event => { try { mergeProbe(JSON.parse(event.data)); } catch (_) {} };
  stream.addEventListener('probe_started', onProbe);
  stream.addEventListener('probe_finished', onProbe);
  stream.onmessage = onProbe;
  stream.onerror = () => { topologyState.telemetryConnected = false; };
}
setInterval(refreshTopology, 5000);
