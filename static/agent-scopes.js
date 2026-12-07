/* Configuración de redes asignadas a los agentes desde una página aislada. */
const agentPage = {config:null, csrfToken:null, editingId:null, agentId:typeof currentAgentContext==='function' ? currentAgentContext().agentId : 'local'};

const DEFAULT_PROFILE = Object.freeze({
  interval_seconds:5, timeout_seconds:1, retry_delays_seconds:[1,2],
  max_in_flight:48, discovery_rate_per_second:16, max_candidates:256,
  tcp_ports:[22,80,443,445,3389,8000,8080,8443]
});

function makeSlug(name, usedSlugs=[]) {
  let base=String(name || '').normalize('NFKD').replace(/[\u0300-\u036f]/g,'').toLowerCase()
    .replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,63).replace(/-+$/g,'');
  if (!base) base='red';
  const used=new Set(usedSlugs);
  if (!used.has(base)) return base;
  for (let suffix=2;suffix<10000;suffix++) {
    const ending=`-${suffix}`, candidate=base.slice(0,63-ending.length).replace(/-+$/g,'')+ending;
    if (!used.has(candidate)) return candidate;
  }
  throw new Error('No se pudo generar un nombre interno único.');
}

function parseNumber(value,fallback,label,{min=Number.MIN_VALUE,max=Infinity,integer=false}={}) {
  if (value == null || String(value).trim()==='') return fallback;
  const number=Number(value);
  if (!Number.isFinite(number) || number<min || number>max || (integer && !Number.isInteger(number)))
    throw new Error(`${label} debe estar entre ${min} y ${max}${integer?' y ser un entero':''}.`);
  return number;
}

function parseNumberList(value,fallback,label,{min,max,integer=false}={}) {
  if (value == null || String(value).trim()==='') return [...fallback];
  const parts=String(value).split(',').map(part=>part.trim());
  const numbers=parts.map(Number);
  if (parts.some(part=>!part) || numbers.some(number=>!Number.isFinite(number) || number<min || number>max || (integer && !Number.isInteger(number))))
    throw new Error(`${label} contiene valores inválidos; usa números entre ${min} y ${max}.`);
  if (new Set(numbers).size!==numbers.length) throw new Error(`${label} no debe repetir valores.`);
  return numbers;
}

function normalizeCidr(value) {
  const parts=String(value || '').trim().split('/');
  if (parts.length!==2 || !/^(0|[1-9]\d*)$/.test(parts[1])) throw new Error('Escribe el rango IPv4 en formato CIDR, por ejemplo 192.168.1.0/24.');
  const prefix=Number(parts[1]), octets=parts[0].split('.');
  if (octets.length!==4 || octets.some(octet=>!/^(0|[1-9]\d*)$/.test(octet) || Number(octet)>255) || prefix>32)
    throw new Error('El rango debe ser una dirección IPv4 válida con prefijo entre /0 y /32.');
  const candidateCount=prefix>=31 ? 2**(32-prefix) : 2**(32-prefix)-2;
  if (candidateCount>256) throw new Error(`Esta red tiene ${candidateCount} direcciones candidatas; por ahora el máximo es 256.`);
  const address=octets.reduce((result,octet)=>((result<<8)|Number(octet))>>>0,0);
  const mask=prefix===0?0:(0xffffffff << (32-prefix))>>>0;
  const network=(address & mask)>>>0;
  const normalized=[(network>>>24)&255,(network>>>16)&255,(network>>>8)&255,network&255].join('.');
  return `${normalized}/${prefix}`;
}

function buildScope(form, scopes=[], existing=null, collectorId='local') {
  const mode=form.mode === 'l3' ? 'l3' : 'l2';
  const methods=[...new Set((form.methods || []).map(value=>String(value).toLowerCase()))]
    .filter(method=>['icmp','arp','tcp'].includes(method) && !(mode==='l3' && method==='arp'));
  if (!methods.length) throw new Error('Selecciona al menos un método de sondeo.');
  const source=existing?.probe_profile || {};
  const ports=parseNumberList(form.tcpPorts,source.tcp_ports || DEFAULT_PROFILE.tcp_ports,'Los puertos TCP',{min:1,max:65535,integer:true});
  const retries=parseNumberList(form.retryDelays,source.retry_delays_seconds || DEFAULT_PROFILE.retry_delays_seconds,'Las pausas entre reintentos',{min:Number.MIN_VALUE,max:3600});
  const profile={
    interval_seconds:parseNumber(form.intervalSeconds,source.interval_seconds || DEFAULT_PROFILE.interval_seconds,'El intervalo',{min:Number.MIN_VALUE,max:3600}),
    timeout_seconds:parseNumber(form.timeoutSeconds,source.timeout_seconds || DEFAULT_PROFILE.timeout_seconds,'El timeout',{min:Number.MIN_VALUE,max:60}),
    retry_delays_seconds:retries,
    max_in_flight:parseNumber(form.maxInFlight,source.max_in_flight || DEFAULT_PROFILE.max_in_flight,'La concurrencia',{min:1,max:64,integer:true}),
    discovery_rate_per_second:parseNumber(form.discoveryRate,source.discovery_rate_per_second || DEFAULT_PROFILE.discovery_rate_per_second,'La tasa de descubrimiento',{min:Number.MIN_VALUE,max:1024}),
    max_candidates:parseNumber(form.maxCandidates,source.max_candidates || DEFAULT_PROFILE.max_candidates,'El máximo de direcciones candidatas',{min:1,max:256,integer:true}),
    tcp_ports:ports
  };
  const name=String(form.name || '').trim();
  const slug=existing?.slug || makeSlug(name,scopes.filter(scope=>scope.id!==existing?.id).map(scope=>scope.slug));
  return {
    id:existing?.id || crypto.randomUUID(), slug, name,
    cidr:normalizeCidr(form.cidr), mode,
    collector_id:collectorId, interface:String(form.interface || '').trim() || null,
    methods, enabled:existing ? existing.enabled === true : false,
    probe_profile:profile
  };
}

function buildRuntimePayload(config,scopes) {
  return {scopes,base_agent_revision:config.revision,global_workers:config.global_workers,retention_seconds:config.retention_seconds};
}

async function sendRuntimeConfig(payload,csrfToken,request=fetch,agentId='local') {
  if (!csrfToken) return {ok:false,unauthorized:true};
  const response=await request(`/api/agents/${encodeURIComponent(agentId)}/scopes`,{method:'PUT',headers:{'Content-Type':'application/json','X-CSRF-Token':csrfToken},body:JSON.stringify(payload)});
  const result=await response.json();
  if (!response.ok) return {ok:false,unauthorized:response.status===401 || response.status===403,error:result.error || result.code || `HTTP ${response.status}`};
  return {ok:true,result};
}

function scopeTargetChanged(existing,candidate) {
  if(!existing) return false;
  const methodsChanged=JSON.stringify([...(existing.methods || [])].sort())!==JSON.stringify([...(candidate.methods || [])].sort());
  const oldPorts=existing.probe_profile?.tcp_ports || [], newPorts=candidate.probe_profile?.tcp_ports || [];
  const portsChanged=JSON.stringify([...oldPorts].sort((a,b)=>a-b))!==JSON.stringify([...newPorts].sort((a,b)=>a-b));
  return existing.cidr!==candidate.cidr || existing.mode!==candidate.mode
    || existing.interface!==candidate.interface || methodsChanged || portsChanged;
}

function escapeAgentHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
}

function formScopeValues() {
  const selected=[...document.querySelectorAll('#scope-form input[type="checkbox"][data-method]:checked')].map(input=>input.value);
  return {
    name:document.querySelector('#scope-name').value,
    cidr:document.querySelector('#scope-cidr').value,
    mode:document.querySelector('#scope-mode').value,
    interface:document.querySelector('#scope-interface').value,
    methods:selected,
    tcpPorts:document.querySelector('#tcp-ports').value,
    intervalSeconds:document.querySelector('#profile-interval').value,
    timeoutSeconds:document.querySelector('#profile-timeout').value,
    maxInFlight:document.querySelector('#profile-workers').value,
    discoveryRate:document.querySelector('#profile-rate').value,
    maxCandidates:document.querySelector('#profile-candidates').value,
    retryDelays:document.querySelector('#profile-retries').value
  };
}

function renderAgentScopes() {
  const config=agentPage.config, list=document.querySelector('#scope-list');
  if (!config || !list) return;
  document.querySelector('#add-scope').disabled=false;
  const scopes=(config.scopes || []).filter(scope=>scope.collector_id===agentPage.agentId);
  const details=agentPage.agent || {};
  const title=document.querySelector('#local-agent-title');
  if(title) title.textContent=details.display_name || (agentPage.agentId==='local'?'Este servidor':'Agente');
  const agentIdValue=document.querySelector('#agent-id-value'); if(agentIdValue) agentIdValue.textContent=agentPage.agentId;
  const kindValue=document.querySelector('#agent-kind-value'); if(kindValue) kindValue.textContent=agentPage.agentId==='local'?'Servidor y agente':'Agente remoto';
  const remoteNote=document.querySelector('#remote-agents-note'); if(remoteNote) remoteNote.hidden=agentPage.agentId!=='local';
  const heading=document.querySelector('#scopes-title');
  if(heading) heading.textContent=`Redes de ${details.display_name || agentPage.agentId}`;
  const eyebrow=document.querySelector('#scopes-eyebrow');
  if(eyebrow) eyebrow.textContent=`REDES ASIGNADAS A ${String(details.display_name || agentPage.agentId).toUpperCase()}`;
  document.querySelector('#scope-count').textContent=String(scopes.length);
  document.querySelector('#agent-revision').textContent=String(config.revision ?? '—');
  const active=scopes.filter(scope=>scope.enabled).length;
  document.querySelector('#local-agent-status').textContent=active ? `${active} ${active===1?'red habilitada':'redes habilitadas'}` : 'Sin redes habilitadas';
  if (!scopes.length) { list.innerHTML='<div class="empty">Este agente aún no tiene redes asignadas.</div>'; return; }
  list.innerHTML=scopes.map(scope=>{
    const methods=(scope.methods || []).map(method=>`<span class="scope-method ${escapeAgentHtml(method)}">${escapeAgentHtml(method.toUpperCase())}</span>`).join('');
    const status=scope.enabled ? '<span class="scope-state enabled">Habilitada</span>' : '<span class="scope-state disabled">Deshabilitada</span>';
    const action=scope.enabled ? 'Deshabilitar' : 'Habilitar';
    return `<article class="scope-card" data-scope-card="${escapeAgentHtml(scope.id)}">
      <div class="scope-card-main"><div class="scope-card-title"><h3>${escapeAgentHtml(scope.name)}</h3>${status}</div>
        <div class="scope-cidr">${escapeAgentHtml(scope.cidr)} <span>·</span> ${scope.mode==='l2'?'Red directa · L2':'Red enrutada · L3'}</div>
        <div class="scope-meta"><span>Interfaz <b>${escapeAgentHtml(scope.interface || 'Automática')}</b></span><span>Métodos ${methods}</span></div></div>
      <div class="scope-card-actions"><button type="button" data-action="edit" data-scope-id="${escapeAgentHtml(scope.id)}" class="secondary-action">Editar</button><button type="button" data-action="toggle" data-scope-id="${escapeAgentHtml(scope.id)}" class="${scope.enabled?'secondary-action':'primary-action'}">${action}</button></div>
    </article>`;
  }).join('');
}

async function loadAgentConfig() {
  const status=document.querySelector('#agents-status');
  try {
    const [runtimeResponse,agentResponse]=await Promise.all([
      fetch('/api/config',{cache:'no-store'}),
      fetch(`/api/agents/${encodeURIComponent(agentPage.agentId)}`,{cache:'no-store'})
    ]);
    if (!runtimeResponse.ok || !agentResponse.ok) throw new Error(`HTTP ${!runtimeResponse.ok?runtimeResponse.status:agentResponse.status}`);
    const runtime=await runtimeResponse.json(), agentPayload=await agentResponse.json();
    agentPage.agent=agentPayload.agent;
    agentPage.config={revision:agentPayload.agent.desired_revision ?? runtime.revision,
      global_workers:runtime.global_workers,retention_seconds:runtime.retention_seconds,
      scopes:agentPayload.scopes || []};
    renderAgentScopes();
    status.textContent='Configuración cargada. Los cambios requieren una sesión administrativa.';
    return agentPage.config;
  } catch(error) {
    status.textContent=`No se pudo cargar la configuración: ${error.message}`;
    document.querySelector('#local-agent-status').textContent='No disponible';
    return null;
  }
}

function closeScopeEditor() {
  document.querySelector('#scope-editor-panel').hidden=true;
  document.querySelector('#scope-form').reset();
  agentPage.editingId=null;
  document.querySelector('#scope-form-status').textContent='';
}

function openScopeEditor(scope=null) {
  const panel=document.querySelector('#scope-editor-panel'), form=document.querySelector('#scope-form');
  form.reset(); agentPage.editingId=scope?.id || null;
  const profile=scope?.probe_profile || agentPage.config?.scopes?.[0]?.probe_profile || DEFAULT_PROFILE;
  document.querySelector('#scope-editor-title').textContent=scope ? 'Editar red' : 'Agregar red';
  document.querySelector('#scope-name').value=scope?.name || '';
  document.querySelector('#scope-cidr').value=scope?.cidr || '';
  document.querySelector('#scope-mode').value=scope?.mode || 'l2';
  document.querySelector('#scope-interface').value=scope?.interface || agentPage.config?.interface || agentPage.config?.scopes?.[0]?.interface || '';
  document.querySelector('#tcp-ports').value=(profile.tcp_ports || DEFAULT_PROFILE.tcp_ports).join(', ');
  document.querySelector('#profile-interval').value=profile.interval_seconds ?? DEFAULT_PROFILE.interval_seconds;
  document.querySelector('#profile-timeout').value=profile.timeout_seconds ?? DEFAULT_PROFILE.timeout_seconds;
  document.querySelector('#profile-workers').value=profile.max_in_flight ?? DEFAULT_PROFILE.max_in_flight;
  document.querySelector('#profile-rate').value=profile.discovery_rate_per_second ?? DEFAULT_PROFILE.discovery_rate_per_second;
  document.querySelector('#profile-candidates').value=profile.max_candidates ?? DEFAULT_PROFILE.max_candidates;
  document.querySelector('#profile-retries').value=(profile.retry_delays_seconds || DEFAULT_PROFILE.retry_delays_seconds).join(', ');
  for (const method of ['icmp','arp','tcp']) document.querySelector(`#method-${method}`).checked=(scope?.methods || (method==='icmp'||method==='arp'?['icmp','arp']:[])).includes(method);
  updateModeHelp();
  document.querySelector('#scope-submit').textContent=scope ? 'Guardar cambios' : 'Guardar red deshabilitada';
  panel.hidden=false;
  document.querySelector('#scope-name').focus();
}

function updateModeHelp() {
  const l3=document.querySelector('#scope-mode').value==='l3', arp=document.querySelector('#method-arp');
  arp.disabled=l3;
  if (l3) arp.checked=false;
  document.querySelector('#mode-help').textContent=l3
    ? 'L3 usa ICMP o TCP a través del router. ARP y la MAC del destino no están disponibles.'
    : 'L2 requiere una red conectada directamente y puede usar ARP para observar MAC.';
}

async function applyAgentScopes(scopes, successMessage) {
  const status=document.querySelector('#agents-status');
  if (!agentPage.csrfToken) { status.textContent='Inicia sesión para guardar cambios.'; return false; }
  const button=document.querySelector('#scope-submit'); button.disabled=true;
  try {
    const payload=buildRuntimePayload(agentPage.config,scopes);
    const outcome=await sendRuntimeConfig(payload,agentPage.csrfToken,fetch,agentPage.agentId);
    if (!outcome.ok && outcome.unauthorized) {
      await loadAgentSession();
      throw new Error('La sesión expiró o cambió. Inicia sesión otra vez y vuelve a guardar; el cambio no se reintentó automáticamente.');
    }
    if (!outcome.ok) throw new Error(outcome.error);
    status.textContent=`${successMessage} Revisión ${outcome.result.revision}.`;
    await loadAgentConfig();
    return true;
  } catch(error) {
    status.textContent=`No se aplicó el cambio: ${error.message}`;
    if (error.message.includes('401') || error.message.includes('403')) status.textContent='La sesión venció; inicia sesión otra vez antes de guardar.';
    return false;
  } finally { button.disabled=false; }
}

async function saveScope(event) {
  event.preventDefault();
  const form=formScopeValues(), scope=document.querySelector('#scope-form-status');
  try {
    const current=agentPage.config.scopes || [];
    const existing=current.find(item=>item.id===agentPage.editingId) || null;
    const candidate=buildScope(form,current,existing,agentPage.agentId);
    if (!candidate.name) throw new Error('Escribe un nombre para identificar la red.');
    if (!candidate.cidr) throw new Error('Escribe el rango de red en formato CIDR.');
    if (!candidate.interface) throw new Error('Indica la interfaz de salida para este agente.');
    const requiresEnable=existing?.enabled && scopeTargetChanged(existing,candidate);
    if (requiresEnable) candidate.enabled=false;
    const next=existing ? current.map(item=>item.id===existing.id?candidate:item) : [...current,candidate];
    const message=requiresEnable
      ? 'Cambios guardados y red deshabilitada. Revisa el rango, modo e interfaz; pulsa Habilitar para iniciar los sondeos.'
      : (existing?'Cambios guardados.':'Red guardada deshabilitada.');
    const ok=await applyAgentScopes(next,message);
    if (ok) closeScopeEditor();
  } catch(error) { scope.textContent=error.message; }
}

async function toggleScope(scopeId) {
  const current=agentPage.config.scopes || [], target=current.find(scope=>scope.id===scopeId);
  if (!target) return;
  const enabling=!target.enabled;
  const action=enabling?'Habilitar':'Deshabilitar';
  const layer=target.mode==='l2'?'L2 directa':'L3 enrutada';
  const confirmation=enabling
    ? `Habilitar “${target.name}” (${target.cidr}, ${layer}, interfaz ${target.interface || 'automática'}) permitirá sondearla con ${target.methods.join(', ').toUpperCase()}. ¿Confirmas que tienes autorización?`
    : `Deshabilitar “${target.name}” detendrá sus nuevos sondeos. ¿Continuar?`;
  if (!window.confirm(confirmation)) return;
  const next=current.map(scope=>scope.id===scopeId?{...scope,enabled:enabling}:scope);
  await applyAgentScopes(next,`${action} · ${target.name}.`);
}

async function loadAgentSession() {
  agentPage.csrfToken=null;
  const form=document.querySelector('#login-form'), logout=document.querySelector('#logout-button');
  form.hidden=true; logout.hidden=true;
  try {
    const response=await fetch('/api/auth/session',{cache:'no-store'});
    if (!response.ok) throw new Error('authentication unavailable');
    const session=await response.json();
    if (session.authenticated) {
      agentPage.csrfToken=session.csrf_token; logout.hidden=false;
      document.querySelector('#auth-state').textContent='Sesión activa';
    } else if (session.configured) {
      form.hidden=false; document.querySelector('#auth-state').textContent='Requiere autenticación';
    } else document.querySelector('#auth-state').textContent='Cuenta no configurada; créala desde la consola local.';
  } catch(_) { document.querySelector('#auth-state').textContent='Autenticación no disponible'; }
}

function initializeAgents() {
  document.querySelector('#add-scope').addEventListener('click',()=>openScopeEditor());
  document.querySelector('#scope-cancel').addEventListener('click',closeScopeEditor);
  document.querySelector('#scope-form').addEventListener('submit',saveScope);
  document.querySelector('#scope-mode').addEventListener('change',updateModeHelp);
  document.querySelector('#scope-list').addEventListener('click',event=>{
    const button=event.target.closest('button[data-action]'); if (!button || !agentPage.config) return;
    if (button.dataset.action==='edit') openScopeEditor(agentPage.config.scopes.find(scope=>scope.id===button.dataset.scopeId));
    else if (button.dataset.action==='toggle') toggleScope(button.dataset.scopeId);
  });
  document.querySelector('#login-form').addEventListener('submit',async event=>{
    event.preventDefault();
    const button=document.querySelector('#login-submit'), password=document.querySelector('#login-password');
    if (button.disabled) return;
    button.disabled=true;
    try {
      const response=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'SOC-Settings'},body:JSON.stringify({username:document.querySelector('#login-user').value.trim(),password:password.value})});
      const result=await response.json();
      document.querySelector('#auth-status').textContent=response.ok?'Sesión iniciada.':(result.error || 'No se pudo iniciar sesión.');
      if (response.ok) { await loadAgentSession(); await loadAgentConfig(); }
    } catch(_) { document.querySelector('#auth-status').textContent='No se pudo contactar con la autenticación.'; }
    finally { password.value=''; button.disabled=false; }
  });
  document.querySelector('#logout-button').addEventListener('click',async()=>{
    const button=document.querySelector('#logout-button'); button.disabled=true;
    try {
      const response=await fetch('/api/auth/logout',{method:'POST',headers:{'X-CSRF-Token':agentPage.csrfToken}});
      if (!response.ok) throw new Error('logout failed');
      agentPage.csrfToken=null; document.querySelector('#auth-status').textContent='Sesión cerrada.'; await loadAgentSession();
    } catch(_) { document.querySelector('#auth-status').textContent='No se pudo confirmar el cierre; vuelve a intentarlo.'; }
    finally { button.disabled=false; }
  });
  loadAgentSession(); loadAgentConfig();
}

initializeAgents();
