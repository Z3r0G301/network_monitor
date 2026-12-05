/* Motor de queries compartido por filtros, preview y autocompletado. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SocQuery = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const FIELDS = new Set(['ip', 'mac', 'status', 'method', 'description', 'event', 'icmp_status', 'arp_status', 'tcp_status']);
  const STATES = ['UP', 'RETRYING', 'DOWN'];

  /** Validate before building NOT/OR nodes: an incomplete method predicate
   * must never silently turn into false and then match every host under NOT.
   */
  function methodState(field, value) {
    const method = field.slice(0, field.indexOf('_'));
    const parts = value.split(':');
    let target = null;
    if (method === 'tcp' && parts.length === 2) {
      if (!/^\d+$/.test(parts[0]) || Number(parts[0]) < 1 || Number(parts[0]) > 65535) throw new Error('puerto TCP inválido: debe estar entre 1 y 65535');
      target = String(Number(parts.shift()));
    }
    if (parts.length !== 1 || !STATES.includes(parts[0].toUpperCase())) throw new Error(`estado inválido o incompleto para ${field}: use UP, RETRYING o DOWN`);
    return {method, target, status:parts[0].toLowerCase()};
  }

  // Keep source ranges and quote provenance: decoded text alone cannot tell
  // the operator OR from the literal "OR", or a field from "status:UP".
  function tokenize(input, tolerant = false) {
    const tokens = [];
    let index = 0;
    while (index < input.length) {
      if (/\s/.test(input[index])) { index += 1; continue; }
      if ('()'.includes(input[index])) { tokens.push({type:input[index], value:input[index], start:index, end:index + 1}); index += 1; continue; }
      const start = index;
      let value = '', quoted = false, hasQuotes = false;
      while (index < input.length) {
        const char = input[index];
        if (quoted) {
          if (char === '\\' && /["\\]/.test(input[index + 1] || '')) { value += input[index + 1]; index += 2; continue; }
          if (char === '"') { quoted = false; index += 1; continue; }
          value += char; index += 1; continue;
        }
        if (char === '"') { quoted = true; hasQuotes = true; index += 1; continue; }
        if (/\s/.test(char) || '()'.includes(char)) break;
        value += char; index += 1;
      }
      if (quoted && !tolerant) throw new Error(`comilla sin cerrar en ${start}`);
      const raw = input.slice(start, index);
      const prefix = raw.match(/^([a-z_-]+):/i);
      const field = prefix && FIELDS.has(prefix[1].toLowerCase()) ? prefix[1].toLowerCase() : null;
      const type = !hasQuotes && /^(AND|OR|NOT)$/.test(value) ? value : 'word';
      tokens.push({type, value, field, raw, start, end:index, hasQuotes, incomplete:quoted});
    }
    return tokens;
  }

  function parseQuery(input) {
    try {
      input = String(input || '');
      if (input.length > 8192) throw new Error('query demasiado larga');
      const tokens = tokenize(input);
      if (tokens.length > 512) throw new Error('demasiados términos');
      let position = 0;
      let depth = 0;
      const peek = () => tokens[position];
      const startsPrimary = token => token && (token.type === 'word' || token.type === '(' || token.type === 'NOT');
      const parsePrimary = () => {
        const token = peek();
        if (!token) throw new Error('se esperaba una expresión');
        if (token.type === '(') {
          position += 1;
          const node = parseOr();
          if (!peek() || peek().type !== ')') throw new Error('falta cerrar paréntesis');
          position += 1;
          return node;
        }
        if (token.type !== 'word') throw new Error(`token inesperado: ${token.value}`);
        position += 1;
        if (token.field) {
          const value = token.value.slice(token.value.indexOf(':') + 1).toLowerCase();
          if (!value) throw new Error(`falta valor para ${token.field}`);
          if (token.field.endsWith('_status')) return {type:'filter', field:token.field, value, methodState:methodState(token.field, value)};
          return {type:'filter', field:token.field, value};
        }
        return {type:'term', value:token.value.toLowerCase()};
      };
      const parseUnary = () => {
        if (++depth > 64) throw new Error('demasiados niveles de agrupación');
        let node;
        if (peek()?.type === 'NOT') { position += 1; node = {type:'not', child:parseUnary()}; }
        else node = parsePrimary();
        depth -= 1;
        return node;
      };
      const parseAnd = () => {
        let node = parseUnary();
        while (peek()?.type === 'AND' || startsPrimary(peek())) {
          if (peek()?.type === 'AND') position += 1;
          const right = parseUnary();
          node = {type:'and', left:node, right};
        }
        return node;
      };
      const parseOr = () => {
        let node = parseAnd();
        while (peek()?.type === 'OR') { position += 1; node = {type:'or', left:node, right:parseAnd()}; }
        return node;
      };
      if (!tokens.length) return {ast:null, error:null};
      const ast = parseOr();
      if (peek()) throw new Error(`token inesperado: ${peek().value}`);
      return {ast, error:null};
    } catch (error) {
      return {ast:null, error:error.message};
    }
  }

  /** Tolerant lexical context for the cursor, also usable inside open quotes.
   * Parsing/evaluation remain strict; only the editor accepts partial tokens.
   */
  function completionContext(input, cursor = input.length, selectionEnd = cursor) {
    if (cursor !== selectionEnd || input.length > 8192) return {disabled:true};
    const tokens = tokenize(input, true);
    const token = tokens.find(item => item.type !== '(' && item.type !== ')' && item.start <= cursor && cursor <= item.end);
    const start = token ? token.start : cursor, end = token ? token.end : cursor;
    const current = input.slice(start, cursor);
    let expectsOperand = true, depth = 0, invalid = false;
    for (const item of tokens.filter(item => item.end <= start && item !== token)) {
      if (item.type === '(') { depth += 1; expectsOperand = true; }
      else if (item.type === ')') { if (expectsOperand || depth === 0) invalid = true; depth -= 1; expectsOperand = false; }
      else if (item.type === 'AND' || item.type === 'OR') { if (expectsOperand) invalid = true; expectsOperand = true; }
      else if (item.type === 'NOT') expectsOperand = true;
      else { if (item.incomplete || (item.field && item.value.endsWith(':'))) invalid = true; expectsOperand = false; }
    }
    const field = token?.field;
    const inValue = field && cursor > start + field.length;
    const literal = token?.hasQuotes && !field;
    const missingClosers = tokens.reduce((count, item) => count + (item.type === '(' ? 1 : item.type === ')' ? -1 : 0), 0);
    return {start, end, current, field:inValue ? field : null, literal, expectsOperand,
      canClose:depth > 0 && missingClosers > 0 && !expectsOperand, disabled:invalid};
  }

  function filterMatches(host, node) {
    const value = node.value;
    if (node.field === 'ip' || node.field === 'mac' || node.field === 'status') return String(host[node.field] ?? '').toLowerCase() === value;
    if (node.field === 'description') return String(host.description ?? '').toLowerCase().includes(value);
    if (node.field === 'event') return (host.events || []).some(event => JSON.stringify(event).toLowerCase().includes(value));
    if (node.methodState) {
      const check = node.methodState;
      return (host.methods || []).some(method => String(method.name).toLowerCase() === check.method &&
        (check.target === null || String(method.target ?? '') === check.target) &&
        String(method.status).toLowerCase() === check.status);
    }
    if (node.field === 'method') return (host.methods || []).some(method => {
      const separator = value.indexOf(':');
      if (separator < 0) return [method.name, method.status, method.target].some(item => String(item ?? '').toLowerCase() === value);
      return String(method.name).toLowerCase() === value.slice(0, separator) && String(method.target ?? '').toLowerCase() === value.slice(separator + 1);
    });
    return false;
  }

  function evaluate(host, node) {
    if (!node) return true;
    if (node.type === 'term') return JSON.stringify(host).toLowerCase().includes(node.value);
    if (node.type === 'filter') return filterMatches(host, node);
    if (node.type === 'not') return !evaluate(host, node.child);
    if (node.type === 'and') return evaluate(host, node.left) && evaluate(host, node.right);
    if (node.type === 'or') return evaluate(host, node.left) || evaluate(host, node.right);
    return false;
  }

  function matchesHost(host, input) {
    const parsed = parseQuery(input);
    return !parsed.error && evaluate(host, parsed.ast);
  }

  return {FIELDS:[...FIELDS], STATES, tokenize, parseQuery, evaluate, completionContext, matchesHost};
}));
