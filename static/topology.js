/* Modelo y render SVG de la topología de observación del agente. */
(function (root) {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const COLORS = ['#d98bff', '#ff9d6c', '#f5c95d', '#69d9e9', '#78adff', '#ef7bca', '#a8e063'];
  const PULSE_TRAVEL_SECONDS = 0.65;
  const PULSE_WAIT_SECONDS = 0.12;

  function tcpColor(port) {
    const value = Number(port) || 0;
    return COLORS[value % COLORS.length];
  }

  function agentStatus(agent, now) {
    if (agent && agent.connection === 'DOWN') return 'DOWN';
    if (agent && agent.scan_status) return agent.scan_status;
    if (!agent || agent.heartbeat_at == null) return 'STARTING';
    return now - Number(agent.heartbeat_at) > Number(agent.stale_after_seconds || 15) ? 'DOWN' : 'UP';
  }

  /** Convierte una IPv4 válida en un entero para mantener el orden de red. */
  function ipv4Number(ip) {
    const octets = String(ip || '').split('.').map(Number);
    if (octets.length !== 4 || octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return null;
    return (((octets[0] << 24) >>> 0) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  }

  /** Enumera las direcciones utilizables, igual que el alcance sondeable del agente. */
  function usableAddresses(cidr, maximum = 4096) {
    const [rawAddress, rawPrefix] = String(cidr || '').split('/');
    const prefix = Number(rawPrefix), address = ipv4Number(rawAddress);
    if (address == null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return [];
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const network = address & mask;
    const total = 2 ** (32 - prefix);
    const count = prefix >= 31 ? total : total - 2;
    if (count < 1 || count > maximum) return [];
    const start = prefix >= 31 ? network : network + 1;
    return Array.from({length:count}, (_, index) => {
      const value = (start + index) >>> 0;
      return `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
    });
  }

  /** Une las direcciones conocidas con las aún no observadas sin persistir estas últimas. */
  function visibleHosts(payload, showUnobserved, recentProbes = []) {
    const observed = new Map((payload.hosts || []).map(host => [host.ip, {...host, observed:true}]));
    const visible = showUnobserved
      ? usableAddresses(payload.network).map(ip => observed.get(ip) || {identity_key:`unobserved:${ip}`, ip, status:'UNKNOWN', methods:[], observed:false})
      : [...observed.values()];
    const included = new Set(visible.map(host => host.ip));
    // A real probe may reach an address before it has become a persistent
    // asset. It receives a temporary node only for the telemetry window.
    recentProbes.forEach(probe => {
      if (!probe.ip || included.has(probe.ip)) return;
      visible.push({identity_key:`probe:${probe.ip}`, ip:probe.ip, status:'UNKNOWN', methods:[], observed:false});
      included.add(probe.ip);
    });
    // Preserve observed hosts even if a malformed or narrowed CIDR does not list them.
    observed.forEach((host, ip) => { if (!included.has(ip)) visible.push(host); });
    return visible.sort((left, right) => ipv4Number(left.ip) - ipv4Number(right.ip));
  }

  function localStartedAt(probe, now) {
    return Number(probe.received_started_at ?? probe.received_at ?? probe.started_at ?? now);
  }

  function localFinishedAt(probe) {
    const value = probe.received_finished_at ?? (probe.finished_at != null ? probe.received_at ?? probe.finished_at : null);
    return value == null ? null : Number(value);
  }

  function pulseForProbe(probe, now) {
    const startedAt = localStartedAt(probe, now);
    const finishedAt = localFinishedAt(probe);
    const outboundEndsAt = startedAt + PULSE_TRAVEL_SECONDS;
    const base = {
      probe_id: probe.probe_id || probe.event_id,
      ip: probe.ip,
      method: probe.method,
      target: probe.target,
      reason: probe.reason,
      kind: probe.method === 'tcp' && probe.target ? `tcp:${probe.target}` : probe.method,
      color: probe.method === 'icmp' ? '#42e2a2' : probe.method === 'arp' ? '#78adff' : tcpColor(probe.target),
      status: probe.success ? 'UP' : 'SCANNING',
    };
    if (now < outboundEndsAt) return {...base, phase:'outbound', progress:Math.max(0, Math.min(1, (now - startedAt) / PULSE_TRAVEL_SECONDS))};
    if (finishedAt == null || now < finishedAt) return {...base, phase:'wait', progress:1};
    if (!probe.success) return null;
    const returnStartsAt = Math.max(finishedAt, outboundEndsAt) + PULSE_WAIT_SECONDS;
    if (now < returnStartsAt) return {...base, phase:'wait', progress:1};
    const returnEndsAt = returnStartsAt + PULSE_TRAVEL_SECONDS;
    if (now >= returnEndsAt) return null;
    return {...base, phase:'return', progress:Math.max(0, Math.min(1, (now - returnStartsAt) / PULSE_TRAVEL_SECONDS))};
  }

  function angleForIp(ip, network, fallbackIndex, fallbackTotal) {
    const [address, rawPrefix] = String(network || '').split('/');
    const value = ipv4Number(ip), base = ipv4Number(address), prefix = Number(rawPrefix);
    if (value != null && base != null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const networkBase = (base & mask) >>> 0;
      const span = 2 ** (32 - prefix);
      if (value >= networkBase && value < networkBase + span) return -Math.PI / 2 + ((value - networkBase) / span) * Math.PI * 2;
    }
    return -Math.PI / 2 + (fallbackIndex * Math.PI * 2 / Math.max(fallbackTotal, 1));
  }

  function radiusForIp(ip, radius) {
    const value = ipv4Number(ip);
    return value == null ? radius : radius * (0.62 + (value % 3) * 0.19);
  }

  function buildModel(payload, now, options = {}) {
    const agent = payload.agent || {};
    const recent = (agent.recent_probes || []).filter(probe => {
      const expiresAt = probe.expires_at == null ? localStartedAt(probe, now) + 2 : Number(probe.expires_at);
      return probe.ip && now < expiresAt;
    });
    const hosts = visibleHosts(payload, Boolean(options.showUnobserved), recent);
    // Telemetry-only targets use the existing reticle. They must never move
    // persistent nodes while a pulse appears or expires.
    const layoutCount = options.showUnobserved ? hosts.length : hosts.filter(host => host.observed).length;
    const width = Math.max(760, Math.min(1180, 420 + layoutCount * 54));
    const height = Math.max(520, Math.min(820, 400 + layoutCount * 18));
    const center = {x: width / 2, y: height / 2};
    const radius = Math.max(165, Math.min(Math.min(width, height) / 2 - 78, 230 + layoutCount * 4));
    const status = agentStatus(agent, now);
    const pulses = recent.map(probe => pulseForProbe(probe, now)).filter(Boolean);
    const modelHosts = hosts.map((host, index) => {
      const angle = angleForIp(host.ip, payload.network, index, hosts.length);
      const hostRadius = radiusForIp(host.ip, radius);
      const x = center.x + Math.cos(angle) * hostRadius;
      const y = center.y + Math.sin(angle) * hostRadius;
      const methods = pulses.filter(pulse => pulse.ip === host.ip).map(pulse => ({...pulse, name:pulse.method, active:true}));
      return {identity_key: host.identity_key, ip: host.ip, label: host.description || host.ip, status: host.status, observed:host.observed, x, y, methods};
    });
    const stableHosts = modelHosts.filter(host => host.observed || options.showUnobserved);
    const pulsesByHost = new Map();
    pulses.forEach(pulse => pulsesByHost.set(pulse.ip, [...(pulsesByHost.get(pulse.ip) || []), pulse]));
    pulsesByHost.forEach(list => list.sort((a, b) => String(a.probe_id).localeCompare(String(b.probe_id))).forEach((pulse, index) => {
      pulse.lane = (index - (list.length - 1) / 2) * 8;
    }));
    return {
      width, height, center,
      agent: {status, scanning: Boolean(agent.scanning), heartbeat_at: agent.heartbeat_at, cycle_id: agent.cycle_id},
      hosts: modelHosts, stableHosts, pulses,
      sectors: recent.filter(probe => probe.reason === 'discovery').map(probe => ({
        probe_id: probe.probe_id || probe.event_id,
        angle: angleForIp(probe.ip, payload.network, 0, 1),
        method: probe.method,
      })),
      observedHostCount: modelHosts.filter(host => host.observed).length,
      links: modelHosts.map(host => ({identity_key: host.identity_key, observed:host.observed, x1: center.x, y1: center.y, x2: host.x, y2: host.y, baseState: status === 'DOWN' ? 'cut' : 'live', methods: host.methods}))
    };
  }

  function element(name, attrs = {}) {
    const node = document.createElementNS(SVG_NS, name);
    Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value)));
    return node;
  }

  function statusText(model) {
    const scope = model.hosts.length === model.observedHostCount
      ? `${model.observedHostCount} hosts observados`
      : `${model.observedHostCount} observados · ${model.hosts.length} direcciones`;
    return `${scope} · agente ${model.agent.status}${model.agent.scanning ? ' · escaneando' : ''}`;
  }

  function setAttributes(node, attrs) {
    Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value)));
  }

  function sectorPath(center, radius, angle, halfWidth = 0.045) {
    const start = angle - halfWidth, end = angle + halfWidth;
    const x1 = center.x + Math.cos(start) * radius, y1 = center.y + Math.sin(start) * radius;
    const x2 = center.x + Math.cos(end) * radius, y2 = center.y + Math.sin(end) * radius;
    return `M ${center.x} ${center.y} L ${x1} ${y1} A ${radius} ${radius} 0 0 1 ${x2} ${y2} Z`;
  }

  function keyedChildren(layer) {
    return new Map([...layer.children].map(node => [node.dataset.key, node]));
  }

  function updateSectorLayer(layer, model) {
    const existing = keyedChildren(layer), wanted = new Set();
    model.sectors.forEach(sector => {
      const key = String(sector.probe_id);
      wanted.add(key);
      let path = existing.get(key);
      if (!path) {
        path = element('path'); path.dataset.key = key; layer.append(path);
      }
      setAttributes(path, {class:`topology-radar-sector ${sector.method}`, d:sectorPath(model.center, Math.min(model.width, model.height) / 2 - 28, sector.angle)});
    });
    existing.forEach((node, key) => { if (!wanted.has(key)) node.remove(); });
  }

  function updatePulseLayer(layer, model) {
    const hosts = new Map(model.hosts.map(host => [host.ip, host]));
    const existing = keyedChildren(layer), wanted = new Set();
    model.pulses.forEach(pulse => {
      const host = hosts.get(pulse.ip);
      if (!host) return;
      const key = `${pulse.probe_id}:${pulse.phase}`;
      wanted.add(key);
      let group = existing.get(key);
      if (!group) {
        group = element('g'); group.dataset.key = key;
        group.append(element('line'), element('circle'));
        const title = element('title'); group.append(title);
        layer.append(group);
      }
      const line = group.children[0], marker = group.children[1], title = group.children[2];
      const dx = host.x - model.center.x, dy = host.y - model.center.y, length = Math.max(1, Math.hypot(dx, dy));
      const ox = -dy / length * pulse.lane, oy = dx / length * pulse.lane;
      const start = {x:model.center.x + ox, y:model.center.y + oy}, end = {x:host.x + ox, y:host.y + oy};
      let x = end.x, y = end.y, lineAttrs = {visibility:'hidden'};
      if (pulse.phase === 'outbound') {
        x = start.x + (end.x - start.x) * pulse.progress;
        y = start.y + (end.y - start.y) * pulse.progress;
        lineAttrs = {x1:start.x, y1:start.y, x2:x, y2:y, visibility:'visible'};
      } else if (pulse.phase === 'return') {
        x = end.x + (start.x - end.x) * pulse.progress;
        y = end.y + (start.y - end.y) * pulse.progress;
        lineAttrs = {x1:x, y1:y, x2:start.x, y2:start.y, visibility:'visible'};
      }
      const tcpDiscovery = pulse.method === 'tcp' && pulse.reason === 'discovery';
      setAttributes(group, {class:`topology-pulse ${pulse.method} ${pulse.phase}${tcpDiscovery ? ' discovery' : ''}`});
      setAttributes(line, {class:'topology-pulse-trail', stroke:pulse.color, ...lineAttrs});
      setAttributes(marker, {class:'topology-pulse-marker', cx:x, cy:y, r:3.5, fill:pulse.color});
      title.textContent = `${pulse.kind}${tcpDiscovery ? ' discovery' : ''} · ${pulse.phase}`;
      let label = group.children[3];
      if (tcpDiscovery) {
        if (!label) { label = element('text', {class:'topology-pulse-label'}); group.append(label); }
        setAttributes(label, {x:x + 7, y:y - 7}); label.textContent = `TCP ${pulse.target}`;
      } else if (label) label.remove();
    });
    existing.forEach((node, key) => { if (!wanted.has(key)) node.remove(); });
  }

  function updateTemporaryNodes(layer, model, showUnobserved) {
    const existing = keyedChildren(layer), wanted = new Set();
    model.hosts.filter(host => !host.observed && !showUnobserved).forEach(host => {
      const key = host.identity_key; wanted.add(key);
      let group = existing.get(key);
      if (!group) { group = element('g'); group.dataset.key = key; group.append(element('circle'), element('text')); layer.append(group); }
      setAttributes(group, {class:'topology-temporary-node', transform:`translate(${host.x} ${host.y})`});
      setAttributes(group.children[0], {r:10});
      setAttributes(group.children[1], {x:0, y:25, 'text-anchor':'middle'}); group.children[1].textContent = host.ip;
    });
    existing.forEach((node, key) => { if (!wanted.has(key)) node.remove(); });
  }

  function render(container, payload, now = Date.now() / 1000, options = {}) {
    const model = buildModel(payload || {}, now, options);
    const renderKey = JSON.stringify([model.agent.status, model.agent.scanning, model.stableHosts.map(host => [host.identity_key, host.label, host.status, host.observed, host.x, host.y])]);
    const status = container.parentElement?.querySelector('[data-topology-status]');
    let svg = container.querySelector('svg');
    if (!svg) { svg = element('svg', {'role':'img', 'aria-labelledby':'topology-title topology-desc'}); container.replaceChildren(svg); }
    if (container.dataset.topologyKey !== renderKey) {
      container.dataset.topologyKey = renderKey;
      svg.setAttribute('viewBox', `0 0 ${model.width} ${model.height}`);
      svg.replaceChildren();
      const title = element('title', {id:'topology-title'}); title.textContent = 'Radar de sondas del agente'; svg.append(title);
      const desc = element('desc', {id:'topology-desc'}); desc.textContent = `${model.observedHostCount} hosts observados de ${model.hosts.length} direcciones mostradas; agente ${model.agent.status}`; svg.append(desc);
      const grid = element('g', {class:'topology-radar-grid'});
      [0.34, 0.67, 1].forEach(ratio => grid.append(element('circle', {cx:model.center.x, cy:model.center.y, r:(Math.min(model.width, model.height) / 2 - 28) * ratio})));
      svg.append(grid);
      const links = element('g', {class:'topology-links'});
      const stableIds = new Set(model.stableHosts.map(host => host.identity_key));
      model.links.filter(link => stableIds.has(link.identity_key)).forEach(link => links.append(element('line', {class:`topology-base ${link.baseState}${link.observed ? '' : ' unknown'}`, x1:link.x1, y1:link.y1, x2:link.x2, y2:link.y2})));
      svg.append(links);
      svg.append(element('g', {'data-topology-sectors':'true'}));
      const nodes = element('g', {class:'topology-nodes'});
      model.stableHosts.forEach(host => {
        const group = element('g', {class:`topology-host ${host.status.toLowerCase()}${host.observed ? '' : ' unobserved'}`, transform:`translate(${host.x} ${host.y})`});
        const circle = element('circle', {r:host.observed ? 24 : 9}); group.append(circle);
        const label = element('text', {class:'topology-host-label', y:host.observed ? 42 : 21, 'text-anchor':'middle'}); label.textContent = host.label; group.append(label);
        if (host.observed) {
          const ip = element('text', {class:'topology-host-ip', y:57, 'text-anchor':'middle'}); ip.textContent = host.ip; group.append(ip);
        }
        nodes.append(group);
      });
      const center = element('g', {class:`topology-agent ${model.agent.status.toLowerCase()}`, transform:`translate(${model.center.x} ${model.center.y})`});
      center.append(element('circle', {r:48}));
      const agentText = element('text', {class:'topology-agent-label', 'text-anchor':'middle', y:4}); agentText.textContent = 'AGENTE'; center.append(agentText);
      const agentState = element('text', {class:'topology-agent-state', 'text-anchor':'middle', y:66}); agentState.textContent = model.agent.scanning ? 'SCANNING' : model.agent.status; center.append(agentState);
      nodes.append(center); svg.append(nodes);
      svg.append(element('g', {'data-topology-temporary-nodes':'true'}));
      svg.append(element('g', {'data-topology-pulses':'true'}));
    }
    updateSectorLayer(svg.querySelector('[data-topology-sectors]'), model);
    updateTemporaryNodes(svg.querySelector('[data-topology-temporary-nodes]'), model, Boolean(options.showUnobserved));
    updatePulseLayer(svg.querySelector('[data-topology-pulses]'), model);
    if (status) status.textContent = statusText(model);
    return model;
  }

  root.SocTopology = {buildModel, ipv4Number, tcpColor, usableAddresses, render};
})(window);
