/* Navegación compartida que conserva siempre el agente y scope seleccionados. */
const AGENT_VIEWS = Object.freeze([
  {key:'overview', label:'Resumen', path:''},
  {key:'hosts', label:'Hosts / IPAM', path:'hosts'},
  {key:'scopes', label:'Scopes', path:'scopes'},
  {key:'topology', label:'Topología', path:'topology'},
  {key:'events', label:'Eventos', path:'events'},
  {key:'configuration', label:'Configuración', path:'configuration'},
]);

function escapeAgentShellText(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
}

function buildAgentNavigation(agentId, selectedView='overview', scopeId=null) {
  const encodedAgent = encodeURIComponent(String(agentId || ''));
  const scopeQuery = scopeId ? `?scope_id=${encodeURIComponent(scopeId)}` : '';
  return AGENT_VIEWS.map(view => {
    const suffix = view.path ? `/${view.path}` : '';
    const active = view.key === selectedView ? ' aria-current="page" class="active"' : '';
    return `<a href="/agents/${encodedAgent}${suffix}${scopeQuery}"${active}>${view.label}</a>`;
  }).join('');
}

function currentAgentRoute(location=window.location) {
  const parts = location.pathname.split('/').filter(Boolean);
  const agentId = parts[1] || '';
  const segment = parts[2] || '';
  const view = AGENT_VIEWS.find(item => item.path === segment)?.key || 'overview';
  return {agentId, view, scopeId:new URLSearchParams(location.search).get('scope_id')};
}

async function initializeAgentShell() {
  const route = currentAgentRoute();
  const nav = document.querySelector('#agent-context-nav');
  const title = document.querySelector('#agent-title');
  const subtitle = document.querySelector('#agent-subtitle');
  const summary = document.querySelector('#agent-summary');
  const viewTitle = document.querySelector('#agent-view-title');
  const viewMessage = document.querySelector('#agent-view-message');
  if (!nav) return;
  nav.innerHTML = buildAgentNavigation(route.agentId, route.view, route.scopeId);
  try {
    const response = await fetch(`/api/agents/${encodeURIComponent(route.agentId)}`, {cache:'no-store'});
    if (!response.ok) throw new Error('No se pudo cargar el agente.');
    const payload = await response.json();
    const agent = payload.agent;
    if (title) title.textContent = route.view === 'hosts' ? 'Hosts / IPAM' : agent.display_name;
    document.title = `${agent.display_name} · SOC Host Monitor`;
    if (subtitle) subtitle.textContent = agent.kind === 'local' ? 'Agente local integrado en este servidor' : 'Agente remoto';
    const enabled = payload.scopes.filter(scope => scope.enabled).length;
    const safeName = escapeAgentShellText(agent.display_name);
    const safeId = escapeAgentShellText(agent.agent_id);
    const safeHealth = escapeAgentShellText(agent.health || 'UNKNOWN');
    if (summary) summary.innerHTML = `<div class="agent-card-heading"><div class="agent-avatar" aria-hidden="true">${escapeAgentShellText(String(agent.display_name).slice(0,1).toUpperCase())}</div><div class="agent-heading-copy"><div class="eyebrow">${agent.kind === 'local' ? 'AGENTE LOCAL' : 'AGENTE REMOTO'}</div><h2>${safeName}</h2><p>Identificador <code>${safeId}</code></p></div><span class="agent-state">${safeHealth}</span></div><div class="agent-facts"><div><span>Scopes</span><b>${payload.scopes.length}</b></div><div><span>Habilitados</span><b>${enabled}</b></div><div><span>Revisión aplicada</span><b>${escapeAgentShellText(agent.applied_revision ?? '—')}</b></div><div><span>Tipo</span><b>${agent.kind === 'local' ? 'Servidor y agente' : 'Remoto'}</b></div></div>`;
    const selected = AGENT_VIEWS.find(item => item.key === route.view) || AGENT_VIEWS[0];
    if (viewTitle) viewTitle.textContent = selected.label;
    if (viewMessage) viewMessage.textContent = selected.key === 'overview' ? 'Estado del agente y resumen de sus redes.' : `La vista ${selected.label} se carga dentro del contexto de este agente.`;
  } catch (error) {
    if (title) title.textContent = 'Agente no disponible';
    if (subtitle) subtitle.textContent = error.message;
    if (summary) summary.textContent = error.message;
    if (viewMessage) viewMessage.textContent = '';
  }
}

initializeAgentShell();
