/* Navegación compartida que conserva siempre el agente y scope seleccionados. */
const AGENT_VIEWS = Object.freeze([
  {key:'overview', label:'Resumen', path:''},
  {key:'hosts', label:'Hosts / IPAM', path:'hosts'},
  {key:'scopes', label:'Scopes', path:'scopes'},
  {key:'topology', label:'Topología', path:'topology'},
  {key:'events', label:'Eventos', path:'events'},
  {key:'configuration', label:'Configuración', path:'configuration'},
]);
let agentShellRefreshGeneration=0;

function escapeAgentShellText(value) {
  return String(value ?? '').replace(/[&<>"']/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[character]));
}

function renderAgentScopeSummary(agentId, scopes) {
  const safeAgent=encodeURIComponent(agentId);
  return scopes.length ? scopes.map(scope=>`<a class="agent-scope-summary" data-stable-key="scope:${escapeAgentShellText(scope.id)}" href="/agents/${safeAgent}/hosts?scope_id=${encodeURIComponent(scope.id)}"><span class="scope-summary-state ${scope.enabled?'enabled':'disabled'}"></span><span><b>${escapeAgentShellText(scope.name)}</b><small>${escapeAgentShellText(scope.cidr)} · ${scope.mode.toUpperCase()} · ${scope.methods.map(method=>escapeAgentShellText(method.toUpperCase())).join(', ')}</small></span><strong>${scope.enabled?'Habilitado':'Deshabilitado'}</strong></a>`).join('') : '<div class="empty">Este agente aún no tiene scopes configurados.</div>';
}

function renderAgentRecentSummary(agentId, events) {
  const safeAgent=encodeURIComponent(agentId);
  return events.length ? events.slice(0,6).map(event=>`<a class="agent-summary-event" data-stable-key="event:${escapeAgentShellText(`${event.scope_id}:${event.event_id ?? event.timestamp}`)}" href="/agents/${safeAgent}/events?scope_id=${encodeURIComponent(event.scope_id)}"><span>${escapeAgentShellText(event.description || event.ip || 'Host')}</span><small>${escapeAgentShellText(event.scope_name || event.scope_slug || event.scope_id)} · ${escapeAgentShellText(formatAgentTimestamp(event.timestamp_iso))}</small></a>`).join('') : '<div class="empty">Sin actividad reciente.</div>';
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

async function refreshAgentShell(route) {
  const generation=++agentShellRefreshGeneration;
  const title=document.querySelector('#agent-title');
  const subtitle=document.querySelector('#agent-subtitle');
  const summary=document.querySelector('#agent-summary');
  const scopeList=document.querySelector('#agent-summary-scopes');
  const eventList=document.querySelector('#agent-summary-events');
  const viewTitle=document.querySelector('#agent-view-title');
  try {
    const response=await fetch(`/api/agents/${encodeURIComponent(route.agentId)}`,{cache:'no-store'});
    if(!response.ok) throw new Error('No se pudo cargar el agente.');
    const payload=await response.json(), agent=payload.agent, scopes=payload.scopes || [];
    if(generation!==agentShellRefreshGeneration) return;
    const selected=AGENT_VIEWS.find(item=>item.key===route.view) || AGENT_VIEWS[0];
    if(title) title.textContent=selected.key==='overview'?agent.display_name:selected.label;
    document.title=`${agent.display_name} · SOC Host Monitor`;
    if(subtitle) subtitle.textContent=agent.kind==='local'?'Agente local integrado en este servidor':'Agente remoto';
    const adminPanel=document.querySelector('#remote-agent-admin');
    if(adminPanel) {
      adminPanel.hidden=agent.kind!=='remote';
      const nameInput=document.querySelector('#remote-agent-name');
      if(nameInput && document.activeElement!==nameInput) nameInput.value=agent.display_name;
    }
    const safeName=escapeAgentShellText(agent.display_name), safeId=escapeAgentShellText(agent.agent_id), safeHealth=escapeAgentShellText(agent.health || 'UNKNOWN');
    if(summary) summary.innerHTML=`<div class="agent-card-heading"><div class="agent-avatar" aria-hidden="true">${escapeAgentShellText(String(agent.display_name).slice(0,1).toUpperCase())}</div><div class="agent-heading-copy"><div class="eyebrow">${agent.kind==='local'?'AGENTE LOCAL':'AGENTE REMOTO'}</div><h2>${safeName}</h2><p>Identificador <code>${safeId}</code></p></div><span class="agent-state">${safeHealth}</span></div><div class="agent-facts"><div><span>Scopes</span><b>${scopes.length}</b></div><div><span>Habilitados</span><b>${scopes.filter(scope=>scope.enabled).length}</b></div><div><span>Revisión aplicada</span><b>${escapeAgentShellText(agent.applied_revision ?? '—')}</b></div><div><span>Tipo</span><b>${agent.kind==='local'?'Servidor y agente':'Remoto'}</b></div></div>`;
    if(viewTitle) viewTitle.textContent=selected.label;
    const scopesLink=document.querySelector('#agent-scopes-link');
    const eventsLink=document.querySelector('#agent-events-link');
    if(scopesLink) scopesLink.href=`/agents/${encodeURIComponent(route.agentId)}/scopes`;
    if(eventsLink) eventsLink.href=`/agents/${encodeURIComponent(route.agentId)}/events`;
    if(scopeList) reconcileStableMarkup(scopeList,renderAgentScopeSummary(route.agentId,scopes));
    if(eventList) {
      const eventsResponse=await fetch(`/api/agents/${encodeURIComponent(route.agentId)}/events`,{cache:'no-store'});
      const eventPayload=eventsResponse.ok?await eventsResponse.json():{events:[]};
      if(generation!==agentShellRefreshGeneration) return;
      reconcileStableMarkup(eventList,renderAgentRecentSummary(route.agentId,eventPayload.events || []));
    }
  } catch(error) {
    if(title && !refreshAgentShell.loaded) title.textContent='Agente no disponible';
    if(subtitle && !refreshAgentShell.loaded) subtitle.textContent=error.message;
  }
  refreshAgentShell.loaded=true;
}

function initializeAgentShell() {
  const route = currentAgentRoute();
  const nav = document.querySelector('#agent-context-nav');
  if (!nav) return;
  nav.innerHTML = buildAgentNavigation(route.agentId, route.view, route.scopeId);
  nav.dataset.agentContextKey=JSON.stringify([route.agentId,route.view,route.scopeId || null]);
  refreshAgentShell.loaded=false;
  refreshAgentShell(route);
  const renameButton=document.querySelector('#rename-remote-agent');
  if(renameButton) renameButton.addEventListener('click',async()=>{
    const status=document.querySelector('#remote-agent-admin-status');
    try {
      const session=await fetch('/api/auth/session',{cache:'no-store'}).then(response=>response.json());
      if(!session.authenticated) throw new Error('Inicia sesión desde Configuración antes de administrar agentes.');
      const response=await fetch(`/api/agents/${encodeURIComponent(route.agentId)}/rename`,{
        method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':session.csrf_token},
        body:JSON.stringify({display_name:document.querySelector('#remote-agent-name').value.trim()})});
      const result=await response.json();
      if(!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
      status.textContent='Nombre actualizado.';
      refreshAgentShell(route);
    } catch(error) { status.textContent=error.message; }
  });
  const revokeButton=document.querySelector('#revoke-remote-agent');
  if(revokeButton) revokeButton.addEventListener('click',async()=>{
    const status=document.querySelector('#remote-agent-admin-status');
    if(!window.confirm('Revocar este agente impedirá que vuelva a autenticarse. Si está desconectado, dejará de sondear al vencer su lease (máximo 15 segundos). ¿Continuar?')) return;
    try {
      const session=await fetch('/api/auth/session',{cache:'no-store'}).then(response=>response.json());
      if(!session.authenticated) throw new Error('Inicia sesión desde Configuración antes de administrar agentes.');
      const response=await fetch(`/api/agents/${encodeURIComponent(route.agentId)}`,{method:'DELETE',headers:{'X-CSRF-Token':session.csrf_token}});
      const result=await response.json();
      if(!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
      status.textContent='Agente revocado. Su lease de sondeo vence en un máximo de 15 segundos.';
      revokeButton.disabled=true;
      refreshAgentShell(route);
    } catch(error) { status.textContent=error.message; }
  });
  setInterval(()=>refreshAgentShell(route),5000);
}

initializeAgentShell();
