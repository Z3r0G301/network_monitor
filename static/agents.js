/* Directorio dinámico: las tarjetas reflejan exclusivamente el catálogo del servidor. */
function escapeAgentDirectoryText(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
}

let agentInviteControlsWired=false;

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
  if (!agentInviteControlsWired) { wireAgentInvitationControls(); agentInviteControlsWired=true; }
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

async function createAgentInvitation() {
  const panel = document.querySelector('#agent-invitation');
  const status = document.querySelector('#agent-invitation-status');
  status.textContent = 'Verificando sesión…';
  try {
    const sessionResponse = await fetch('/api/auth/session', {cache:'no-store'});
    const session = await sessionResponse.json();
    if (!session.authenticated) {
      status.textContent = session.configured
        ? 'Inicia sesión en Configuración y vuelve a crear la invitación.'
        : 'Primero crea la cuenta administradora en Configuración.';
      panel.hidden = false;
      return;
    }
    const response = await fetch('/api/agent-invitations', {
      method:'POST', headers:{'Content-Type':'application/json', 'X-CSRF-Token':session.csrf_token}, body:'{}', cache:'no-store'
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
    document.querySelector('#agent-invitation-token').value = result.token;
    document.querySelector('#agent-install-command').textContent = result.command;
    panel.hidden = false;
    status.textContent = `Vence ${new Date(result.expires_at * 1000).toLocaleTimeString()}. Si se pierde, genera otra invitación.`;
    panel.scrollIntoView({behavior:'smooth', block:'nearest'});
  } catch (error) {
    panel.hidden = false;
    status.textContent = `No se pudo generar la invitación: ${error.message}`;
  }
}

function wireAgentInvitationControls() {
  document.querySelector('#add-agent').addEventListener('click', createAgentInvitation);
  document.querySelector('#copy-agent-invitation').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(document.querySelector('#agent-invitation-token').value); document.querySelector('#agent-invitation-status').textContent = 'Token copiado. Compártelo solo con la máquina que vas a enrolar.'; }
    catch (_) { document.querySelector('#agent-invitation-status').textContent = 'No se pudo copiar; selecciona el token y cópialo manualmente.'; }
  });
  document.querySelector('#copy-agent-command').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(document.querySelector('#agent-install-command').textContent); document.querySelector('#agent-invitation-status').textContent = 'Comando copiado.'; }
    catch (_) { document.querySelector('#agent-invitation-status').textContent = 'No se pudo copiar el comando.'; }
  });
}

initializeAgentDirectory();
setInterval(initializeAgentDirectory,5000);
