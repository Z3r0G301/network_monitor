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

function renderAgentSummary(agentId, scopes, events) {
  const safeAgent=encodeURIComponent(agentId);
  const scopeCards=scopes.length ? scopes.map(scope=>`<a class="agent-scope-summary" href="/agents/${safeAgent}/hosts?scope_id=${encodeURIComponent(scope.id)}"><span class="scope-summary-state ${scope.enabled?'enabled':'disabled'}"></span><span><b>${escapeAgentShellText(scope.name)}</b><small>${escapeAgentShellText(scope.cidr)} · ${scope.mode.toUpperCase()} · ${scope.methods.map(method=>escapeAgentShellText(method.toUpperCase())).join(', ')}</small></span><strong>${scope.enabled?'Habilitado':'Deshabilitado'}</strong></a>`).join('') : '<div class="empty">Este agente aún no tiene scopes configurados.</div>';
  const eventRows=events.length ? events.slice(0,6).map(event=>`<a class="agent-summary-event" href="/agents/${safeAgent}/events?scope_id=${encodeURIComponent(event.scope_id)}"><span>${escapeAgentShellText(event.description || event.ip || 'Host')}</span><small>${escapeAgentShellText(event.scope_name || event.scope_slug || event.scope_id)} · ${escapeAgentShellText(formatAgentTimestamp(event.timestamp_iso))}</small></a>`).join('') : '<div class="empty">Sin actividad reciente.</div>';
  return `<div class="agent-summary-columns"><section><div class="list-heading"><div><div class="eyebrow">ALCANCE</div><h3>Scopes del agente</h3></div><a href="/agents/${safeAgent}/scopes">Administrar</a></div><div class="agent-summary-scopes">${scopeCards}</div></section><section><div class="list-heading"><div><div class="eyebrow">ACTIVIDAD</div><h3>Actualizaciones recientes</h3></div><a href="/agents/${safeAgent}/events">Ver eventos</a></div><div class="agent-summary-events">${eventRows}</div></section></div>`;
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
    const selected = AGENT_VIEWS.find(item => item.key === route.view) || AGENT_VIEWS[0];
    if (title) title.textContent = selected.key === 'overview' ? agent.display_name : selected.label;
    document.title = `${agent.display_name} · SOC Host Monitor`;
    if (subtitle) subtitle.textContent = agent.kind === 'local' ? 'Agente local integrado en este servidor' : 'Agente remoto';
    const enabled = payload.scopes.filter(scope => scope.enabled).length;
    const safeName = escapeAgentShellText(agent.display_name);
    const safeId = escapeAgentShellText(agent.agent_id);
    const safeHealth = escapeAgentShellText(agent.health || 'UNKNOWN');
    if (summary) summary.innerHTML = `<div class="agent-card-heading"><div class="agent-avatar" aria-hidden="true">${escapeAgentShellText(String(agent.display_name).slice(0,1).toUpperCase())}</div><div class="agent-heading-copy"><div class="eyebrow">${agent.kind === 'local' ? 'AGENTE LOCAL' : 'AGENTE REMOTO'}</div><h2>${safeName}</h2><p>Identificador <code>${safeId}</code></p></div><span class="agent-state">${safeHealth}</span></div><div class="agent-facts"><div><span>Scopes</span><b>${payload.scopes.length}</b></div><div><span>Habilitados</span><b>${enabled}</b></div><div><span>Revisión aplicada</span><b>${escapeAgentShellText(agent.applied_revision ?? '—')}</b></div><div><span>Tipo</span><b>${agent.kind === 'local' ? 'Servidor y agente' : 'Remoto'}</b></div></div>`;
    if (viewTitle) viewTitle.textContent = selected.label;
    if (viewMessage) {
      if (selected.key === 'overview') {
        const eventsResponse=await fetch(`/api/agents/${encodeURIComponent(route.agentId)}/events`,{cache:'no-store'});
        const eventPayload=eventsResponse.ok ? await eventsResponse.json() : {events:[]};
        viewMessage.innerHTML=renderAgentSummary(route.agentId,payload.scopes,eventPayload.events || []);
      } else viewMessage.textContent = `La vista ${selected.label} se carga dentro del contexto de este agente.`;
    }
  } catch (error) {
    if (title) title.textContent = 'Agente no disponible';
    if (subtitle) subtitle.textContent = error.message;
    if (summary) summary.textContent = error.message;
    if (viewMessage) viewMessage.textContent = '';
  }
}

initializeAgentShell();
