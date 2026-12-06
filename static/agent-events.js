/* Historial acotado al agente solicitado; cada fila conserva scope y host. */
function escapeAgentEvent(value) { return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function renderAgentEvents(events) {
  if (!events.length) return '<div class="empty">Este agente aún no registra eventos.</div>';
  return events.map(event => {
    const title = event.description || event.ip || 'Host';
    const metadata=event.old_status==='METADATA' || event.new_status==='METADATA';
    const change=metadata?'Descripción actualizada':([event.old_status,event.new_status].filter(Boolean).join(' → ') || 'Actualización');
    const detail=event.details || '';
    return `<article class="agent-event-row" data-stable-key="event:${escapeAgentEvent(`${event.agent_id}:${event.scope_id}:${event.event_id ?? event.timestamp}`)}"><span class="activity-status" data-status="${escapeAgentEvent(event.new_status)}"></span><div class="agent-event-main"><b>${escapeAgentEvent(title)}</b><small>${escapeAgentEvent(event.ip || '')} · ${escapeAgentEvent(event.scope_name || event.scope_slug || event.scope_id)}</small></div><span class="agent-event-change">${escapeAgentEvent(change)}${detail?`<small class="agent-event-detail">${escapeAgentEvent(detail)}</small>`:''}</span><time datetime="${escapeAgentEvent(event.timestamp_iso || '')}">${escapeAgentEvent(formatAgentTimestamp(event.timestamp_iso))}</time></article>`;
  }).join('');
}
async function refreshAgentEvents() {
  const {agentId,scopeId}=currentAgentContext();
  try {
    const query=scopeId ? `?scope_id=${encodeURIComponent(scopeId)}` : '';
    const response=await fetch(`/api/agents/${encodeURIComponent(agentId)}/events${query}`,{cache:'no-store'});
    if(!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload=await response.json();
    reconcileStableMarkup(document.querySelector('#agent-events'),renderAgentEvents(payload.events || []));
    document.querySelector('#events-updated').textContent=`${(payload.events || []).length} eventos`;
  } catch(error) { document.querySelector('#agent-events').textContent=`No se pudieron cargar los eventos: ${error.message}`; }
}
refreshAgentEvents();
setInterval(refreshAgentEvents,5000);
