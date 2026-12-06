/* Helpers de URL y preferencias para vistas pertenecientes a un agente. */
function agentScopeStorageKey(agentId) {
  return `soc-monitor-scope:${String(agentId || '')}`;
}

function readAgentScopePreference(storage, agentId, queryScopeId=null) {
  return queryScopeId || storage.getItem(agentScopeStorageKey(agentId)) || null;
}

function saveAgentScopePreference(storage, agentId, scopeId) {
  if (scopeId) storage.setItem(agentScopeStorageKey(agentId), scopeId);
  else storage.removeItem(agentScopeStorageKey(agentId));
}

function currentAgentContext(location=window.location) {
  const segments = location.pathname.split('/').filter(Boolean);
  return {agentId:segments[1] || '', view:segments[2] || '', scopeId:new URLSearchParams(location.search).get('scope_id')};
}
