/* Directorio dinámico: las tarjetas reflejan exclusivamente el catálogo del servidor. */
function escapeAgentDirectoryText(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
}

function renderAgentCards(agents) {
  if (!Array.isArray(agents) || agents.length === 0) return '<div class="empty">Todavía no hay agentes registrados.</div>';
  return agents.map(agent => {
    const id = encodeURIComponent(String(agent.agent_id || ''));
    const name = escapeAgentDirectoryText(agent.display_name || agent.agent_id);
    const health = escapeAgentDirectoryText(agent.health || 'UNKNOWN');
    const kind = agent.kind === 'local' ? 'Agente local del servidor' : 'Agente remoto';
    const total = Number(agent.scope_count) || 0;
    const enabled = Number(agent.enabled_scope_count) || 0;
    return `<a class="agent-directory-card" data-stable-key="agent:${escapeAgentDirectoryText(agent.agent_id)}" href="/agents/${id}">
      <div class="agent-directory-card-heading"><span class="agent-avatar" aria-hidden="true">${escapeAgentDirectoryText(name.slice(0,1).toUpperCase())}</span><div><div class="eyebrow">${escapeAgentDirectoryText(kind)}</div><h3>${name}</h3></div><span class="agent-state">${health}</span></div>
      <div class="agent-directory-facts"><span>${total} ${total === 1 ? 'red' : 'redes'}</span><span>${enabled} habilitadas</span><span>Revisión ${escapeAgentDirectoryText(agent.applied_revision ?? '—')}</span></div>
      <span class="agent-directory-open">Abrir agente <span aria-hidden="true">→</span></span>
    </a>`;
  }).join('');
}

async function initializeAgentDirectory() {
  const container = document.querySelector('#agent-directory');
  const status = document.querySelector('#agents-status');
  try {
    const response = await fetch('/api/agents', {cache:'no-store'});
    if (!response.ok) throw new Error('No se pudo cargar el catálogo de agentes.');
    const payload = await response.json();
    reconcileStableMarkup(container,renderAgentCards(payload.agents));
    status.textContent = '';
  } catch (error) {
    container.textContent = 'No se pudo cargar la lista de agentes.';
    status.textContent = error.message;
  }
}

initializeAgentDirectory();
setInterval(initializeAgentDirectory,5000);
