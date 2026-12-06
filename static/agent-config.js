/* Diagnóstico de la configuración efectiva del agente, no del servidor global. */
function escapeAgentConfig(value) { return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function loadAgentConfiguration() {
  const {agentId}=currentAgentContext();
  const target=document.querySelector('#agent-config-card');
  document.querySelector('#agent-scopes-link').href=`/agents/${encodeURIComponent(agentId)}/scopes`;
  try {
    const response=await fetch(`/api/agents/${encodeURIComponent(agentId)}`,{cache:'no-store'});
    if(!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload=await response.json(), agent=payload.agent, scopes=payload.scopes || [];
    const methods=[...new Set(scopes.flatMap(scope=>scope.methods || []))].sort();
    target.innerHTML=`<div class="settings-heading"><div><div class="eyebrow">IDENTIDAD DEL AGENTE</div><h2>${escapeAgentConfig(agent.display_name)}</h2></div><span class="agent-state">${escapeAgentConfig(agent.health || 'UNKNOWN')}</span></div><div class="agent-facts"><div><span>ID interno</span><b>${escapeAgentConfig(agent.agent_id)}</b></div><div><span>Tipo</span><b>${agent.kind === 'local' ? 'Servidor y agente local' : 'Remoto'}</b></div><div><span>Revisión aplicada</span><b>${escapeAgentConfig(agent.applied_revision ?? '—')}</b></div><div><span>Scopes habilitados</span><b>${scopes.filter(scope=>scope.enabled).length} / ${scopes.length}</b></div><div><span>Métodos asignados</span><b>${escapeAgentConfig(methods.map(method=>method.toUpperCase()).join(', ') || 'Ninguno')}</b></div><div><span>Capacidades remotas</span><b>${agent.kind === 'local' ? 'Ejecución local disponible' : 'No declaradas'}</b></div></div>`;
  } catch(error) { target.textContent=`No se pudo cargar la configuración del agente: ${error.message}`; }
}
loadAgentConfiguration();
