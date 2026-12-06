/* Resumen global: estado del agente y eventos con procedencia visible, sin IPAM. */
const overviewState = {payload:null, fetchedAt:0};

function escapeOverview(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
}

function elapsedOverview(timestamp) {
  const seconds = Math.max(0, Math.floor(Date.now()/1000 - Number(timestamp || 0)));
  if (seconds < 60) return `hace ${seconds} s`;
  const minutes = Math.floor(seconds/60);
  if (minutes < 60) return `hace ${minutes} min`;
  return `hace ${Math.floor(minutes/60)} h ${minutes%60} min`;
}

function overviewAgentCards(agents) {
  if (!agents.length) return '<div class="empty">No hay agentes registrados.</div>';
  return agents.map(agent => `<a class="overview-agent-card" data-stable-key="agent:${escapeOverview(agent.agent_id)}" href="/agents/${encodeURIComponent(agent.agent_id)}"><div><span class="overview-status-dot" data-status="${escapeOverview(agent.health)}"></span><div><b>${escapeOverview(agent.display_name)}</b><small>${agent.kind === 'local' ? 'Agente local' : 'Agente remoto'}</small></div></div><strong>${escapeOverview(agent.health || 'UNKNOWN')}</strong><footer>${Number(agent.enabled_scope_count)||0} de ${Number(agent.scope_count)||0} scopes habilitados · revisión ${escapeOverview(agent.applied_revision ?? '—')}</footer></a>`).join('');
}

function overviewActivityRows(events) {
  if (!events.length) return '<div class="empty">Aún no hay actividad registrada.</div>';
  return events.map(event => {
    const source = `/agents/${encodeURIComponent(event.agent_id)}/events?scope_id=${encodeURIComponent(event.scope_id)}`;
    const title = event.description || event.ip || 'Host';
    const metadata=event.old_status==='METADATA' || event.new_status==='METADATA';
    const status=metadata?'Descripción actualizada':([event.old_status,event.new_status].filter(Boolean).join(' → ') || 'Actualización');
    const eventKey=`${event.agent_id}:${event.scope_id}:${event.event_id ?? event.timestamp}`;
    return `<a class="overview-activity-row" data-stable-key="event:${escapeOverview(eventKey)}" href="${source}"><span class="activity-status" data-status="${escapeOverview(event.new_status)}"></span><span class="overview-activity-main"><b>${escapeOverview(title)}</b><small>${escapeOverview(event.ip || '')} · ${escapeOverview(event.scope_name || event.scope_slug || event.scope_id)}</small>${event.details?`<small class="overview-activity-detail">${escapeOverview(event.details)}</small>`:''}</span><span class="overview-activity-state">${escapeOverview(status)}</span><time datetime="${escapeOverview(event.timestamp_iso || '')}">${elapsedOverview(event.timestamp)}</time><span class="overview-activity-source">${escapeOverview(event.agent_id)}</span></a>`;
  }).join('');
}

function renderOverview() {
  if (!overviewState.payload) return;
  reconcileStableMarkup(document.querySelector('#overview-agents'),overviewAgentCards(overviewState.payload.agents || []));
  reconcileStableMarkup(document.querySelector('#overview-activity'),overviewActivityRows(overviewState.payload.activity || []));
  document.querySelector('#overview-updated').textContent = `Actualizado ${elapsedOverview(overviewState.fetchedAt)}`;
}

async function refreshOverview() {
  try {
    const response = await fetch('/api/overview', {cache:'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    overviewState.payload = await response.json();
    overviewState.fetchedAt = Date.now()/1000;
    renderOverview();
  } catch (error) {
    document.querySelector('#overview-agents').textContent = 'No se pudo cargar el estado de los agentes.';
    document.querySelector('#overview-activity').textContent = error.message;
  }
}

refreshOverview();
setInterval(refreshOverview, 5000);
setInterval(renderOverview, 1000);
