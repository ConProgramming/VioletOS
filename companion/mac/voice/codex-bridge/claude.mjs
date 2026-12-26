// Claude Code CLI stream-json client (`claude -p --input-format stream-json --output-format stream-json`)
// for violet_voice. Implements the same session interface as `./codex.mjs` and `./antigravity.mjs` for `bridge.mjs`.
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { createInterface } from 'node:readline';

const MAX_MCP_BODY = 8 * 1024 * 1024;
const refuse = (code, msg) => Object.assign(Error(msg), { code });
const hashId = v => (v ? createHash('sha256').update(String(v).trim().toLowerCase()).digest('hex').slice(0, 24) : null);

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a, 'utf8'), bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function classifyError(err) {
  const m = String(err?.message || err || '').toLowerCase();
  if (/unauthenticated|not logged in|not signed in|invalid api key|authentication|login required/.test(m)) return 'claude_login_required';
  if (m.includes('model') && /not found|unavailable|unsupported|not available/.test(m)) return 'model_unavailable';
  if (/usage limit|credit|quota|billing/.test(m)) return 'usage_limit';
  if (/rate limit|429|too many requests/.test(m)) return 'rate_limit';
  if (/overloaded|529|503/.test(m)) return 'overloaded';
  if (m.includes('context') && /length|limit|exceeded|too long/.test(m)) return 'chat_too_long';
  return 'turn_failed';
}

function toMcpResult(result) {
  const content = [];
  for (const item of Array.isArray(result?.contentItems) ? result.contentItems : []) {
    if (item?.type === 'inputText' && typeof item.text === 'string') content.push({ type: 'text', text: item.text });
    else if (item?.type === 'inputImage' && typeof item.imageUrl === 'string') {
      const m = /^data:([^;]+);base64,(.+)$/.exec(item.imageUrl);
      if (m) content.push({ type: 'image', mimeType: m[1], data: m[2] });
    }
  }
  if (!content.length) content.push({ type: 'text', text: JSON.stringify({ status: result?.success ? 'ok' : 'error' }) });
  return { content, isError: result?.success === false };
}

export class Claude extends EventEmitter {
  constructor(root, runtime = {}) {
    super();
    Object.assign(this, {
      root, runtime, nextId: 1, nextTurnSeq: 0, pending: new Map(), thread: null, active: null,
      ended: false, closing: false, turnRoutes: new Map(), switchingTurns: new Set(), endedTurns: new Set(),
      identity: null, clientVersion: null, authMode: 'claude', selectedModel: runtime.model || 'sonnet',
      currentModel: null, currentEffort: null, serviceTier: 'default', actualServiceTier: 'default',
      catalog: new Map(), mcpServer: null, mcpToken: randomBytes(24).toString('hex'),
      registeredTools: new Set((runtime.dynamicTools || []).map(t => t?.name).filter(Boolean)),
      turnText: '', sawDelta: false, turnTimer: null,
    });
  }

  binary() { return process.env.VIOLET_CLAUDE_BIN || 'claude'; }
  accountHashes() { return this.identity ? [...this.identity] : null; }
  turnFailed(error) { return error?.code || classifyError(error); }
  async forwardToolImages(_params, result) { return result; }

  verifyAccount() {
    if (process.env.VIOLET_CLAUDE_SKIP_LOGIN_CHECK === '1') {
      return this.checkIdentity(process.env.VIOLET_CLAUDE_ACCOUNT_EMAIL || 'claude@local');
    }
    try {
      const env = { ...process.env };
      delete env.SSH_CLIENT; delete env.SSH_TTY; delete env.SSH_CONNECTION;
      const out = execFileSync(this.binary(), ['auth', 'status'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000, env });
      const parsed = JSON.parse(out.slice(out.indexOf('{'), out.lastIndexOf('}') + 1));
      if (parsed?.loggedIn) {
        this.authMode = parsed.authMethod || 'claude';
        return this.checkIdentity(parsed.email || parsed.orgName || parsed.authMethod || 'claude-oauth');
      }
      if (process.env.ANTHROPIC_API_KEY) {
        this.authMode = 'api_key';
        return this.checkIdentity('anthropic-api-key');
      }
      throw refuse('claude_login_required', 'Sign in with Claude Code is required');
    } catch (error) {
      if (['claude_login_required', 'account_changed', 'claude_missing'].includes(error?.code)) throw error;
      if (error?.code === 'ENOENT') throw refuse('claude_missing', 'Claude Code CLI (claude) is not installed on this Mac');
      if (process.env.ANTHROPIC_API_KEY) { this.authMode = 'api_key'; return this.checkIdentity('anthropic-api-key'); }
      throw refuse('claude_login_required', 'Sign in with Claude Code is required');
    }
  }

  checkIdentity(email) {
    const now = [hashId(email)];
    if (this.identity && this.identity[0] !== now[0]) throw refuse('account_changed', 'A different Claude Code account is signed in');
    this.identity = now;
  }

  async startMcpServer() {
    const tools = this.runtime.dynamicTools || [];
    if (!tools.length) return null;
    const registered = new Map(tools.map(t => [t.name, t]));
    const server = http.createServer((req, res) => {
      if (req.method !== 'POST' || req.url !== '/mcp') return (res.writeHead(404), res.end());
      if (!this.mcpToken || !safeEqual(req.headers.authorization, `Bearer ${this.mcpToken}`)) return (res.writeHead(401), res.end());
      const chunks = [];
      let bytes = 0, overflow = false;
      req.on('data', chunk => {
        if ((bytes += chunk.length) > MAX_MCP_BODY) { overflow = true; res.writeHead(413); res.end(); req.destroy(); return; }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (overflow) return;
        let body;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return (res.writeHead(400), res.end()); }
        const { id, method, params } = body;
        if (method?.startsWith('notifications/')) return (res.writeHead(202), res.end());
        const reply = payload => {
          const data = JSON.stringify({ jsonrpc: '2.0', id, result: payload });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) });
          res.end(data);
        };
        if (method === 'initialize') return reply({ protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'violet', version: '1.0.0' } });
        if (method === 'tools/list') {
          return reply({ tools: [...registered.values()].map(t => ({ name: t.name, description: t.description || '', inputSchema: t.inputSchema || { type: 'object', properties: {} } })) });
        }
        if (method === 'tools/call') {
          const tool = params?.name;
          if (!registered.has(tool) || !this.runtime.handleToolCall) {
            return reply({ content: [{ type: 'text', text: JSON.stringify({ status: 'error', reason: 'unknown_tool' }) }], isError: true });
          }
          Promise.resolve(this.runtime.handleToolCall({ threadId: this.thread, turnId: this.active, callId: String(id ?? Date.now()), tool, arguments: params?.arguments || {} }))
            .then(r => reply(toMcpResult(r)))
            .catch(e => reply({ content: [{ type: 'text', text: JSON.stringify({ status: 'error', reason: e.message }) }], isError: true }));
          return;
        }
        reply({});
      });
    });
    server.headersTimeout = 10000;
    server.requestTimeout = 65000;
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    this.mcpServer = server;
    return {
      violet: {
        type: 'http',
        url: `http://127.0.0.1:${server.address().port}/mcp`,
        headers: { Authorization: `Bearer ${this.mcpToken}` },
      },
    };
  }

  async init() {
    this.verifyAccount();
    const mcpServers = await this.startMcpServer();
    const args = [
      '-p',
      '--input-format', 'stream-json',
      '--output-format', 'stream-json',
      '--verbose',
      '--include-partial-messages',
      '--no-session-persistence',
      '--setting-sources', '',
      '--disable-slash-commands',
      '--strict-mcp-config',
      '--mcp-config', JSON.stringify({ mcpServers: {} }),
      '--permission-prompts', 'host',
      '--permission-mode', 'manual',
      '--tools', '',
      '--model', this.selectedModel,
    ];
    if (this.runtime.developerInstructions) args.push('--system-prompt', this.runtime.developerInstructions);
    const extra = process.env.VIOLET_CLAUDE_ARGS ? process.env.VIOLET_CLAUDE_ARGS.split(' ').filter(Boolean) : [];
    args.push(...extra);

    this.child = spawn(this.binary(), args, { cwd: this.root, stdio: ['pipe', 'pipe', 'pipe'], env: process.env });
    this.child.stderr.on('data', () => {});
    this.child.stdin.on('error', () => {});
    this.child.on('error', () => this.emit('failure', 'Claude Code process failed to start'));
    this.child.on('exit', () => {
      this.ended = true;
      this.mcpToken = null;
      try { this.mcpServer?.close(); } catch {}
      this.mcpServer = null;
      if (this.turnTimer) { clearTimeout(this.turnTimer); this.turnTimer = null; }
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error('Claude Code process stopped')); }
      this.pending.clear();
      const turn = this.active;
      this.active = null;
      if (turn) this.emit('turnEnded', { id: turn });
      if (!this.closing) this.emit('failure', 'Claude Code process stopped');
    });

    createInterface({ input: this.child.stdout }).on('line', line => {
      let e;
      try { e = JSON.parse(line); } catch { return; }
      if (e.type === 'control_response') {
        const r = e.response || {};
        const p = this.pending.get(r.request_id);
        if (!p) return;
        this.pending.delete(r.request_id);
        clearTimeout(p.timer);
        if (r.subtype === 'error') p.reject(new Error(r.error || 'Claude Code control request failed'));
        else p.resolve(r.response || {});
        return;
      }
      if (e.type === 'control_request') return this.handleControlRequest(e.request_id, e.request || {});
      if (e.type === 'system' && e.session_id) { this.thread = e.session_id; return; }
      if (e.type === 'stream_event') return this.handleStreamEvent(e.event || {});
      if (e.type === 'assistant') return this.handleAssistant(e.message || {});
      if (e.type === 'result') return this.handleResult(e);
    });

    const hello = await this.control({ subtype: 'initialize' });
    this.clientVersion = hello?.claude_code_version ? `claude-code ${hello.claude_code_version}` : 'claude-code';
    this.thread = this.thread || hello?.session_id || `claude-${randomBytes(8).toString('hex')}`;
    this.currentModel = this.selectedModel;
    for (const m of Array.isArray(hello?.models) ? hello.models : []) {
      if (!m?.value || m.value === 'default') continue;
      this.catalog.set(m.value, { id: m.value, efforts: new Set(m.supportedEffortLevels || []) });
    }
    if (mcpServers) {
      const mcpResp = await this.control({ subtype: 'mcp_set_servers', servers: mcpServers });
      if (mcpResp?.errors && Object.keys(mcpResp.errors).length > 0) {
        throw refuse('turn_failed', 'Could not attach Violet tools to Claude Code');
      }
    }
  }

  handleControlRequest(requestId, request) {
    if (request.subtype !== 'can_use_tool') {
      return this.write({ type: 'control_response', response: { subtype: 'error', request_id: requestId, error: 'Unsupported control request' } });
    }
    const name = request.tool_name || request.toolName || '';
    const input = request.input || {};
    const allow = name.startsWith('mcp__violet__') && this.registeredTools.has(name.slice('mcp__violet__'.length));
    const decision = allow
      ? { behavior: 'allow', updatedInput: input }
      : { behavior: 'deny', message: 'Only registered Violet tools are allowed in voice sessions.' };
    this.write({ type: 'control_response', response: { subtype: 'success', request_id: requestId, response: decision } });
  }

  handleStreamEvent(ev) {
    if (ev.type === 'content_block_delta' && ev.delta?.type === 'text_delta' && ev.delta.text) {
      this.sawDelta = true;
      this.turnText += ev.delta.text;
      this.emit('textDelta', { delta: ev.delta.text, turnId: this.active, itemId: this.active });
    } else if (ev.type === 'content_block_start' && ev.content_block?.type === 'tool_use') {
      this.emit('toolActivity', 'item/started', { item: { type: 'dynamicToolCall', name: ev.content_block.name } });
    }
  }

  handleAssistant(message) {
    if (this.sawDelta || !Array.isArray(message?.content)) return;
    const text = message.content.filter(b => b?.type === 'text' && typeof b.text === 'string').map(b => b.text).join('');
    if (text) this.turnText = text;
  }

  handleResult(e) {
    if (this.turnTimer) { clearTimeout(this.turnTimer); this.turnTimer = null; }
    const turnId = this.active;
    if (!turnId) return;
    const isError = e.is_error === true || String(e.subtype || '').startsWith('error');
    if (isError) {
      const msg = (Array.isArray(e.errors) && e.errors[0]) || e.result || 'Claude Code turn failed';
      return this.finishTurn(turnId, 'failed', { message: msg, code: classifyError(msg) });
    }
    const final = this.turnText || (typeof e.result === 'string' ? e.result : '');
    if (final) this.emit('message', final, 'final_answer', turnId);
    this.finishTurn(turnId, 'completed', null);
  }

  async submit(text, route) {
    if (this.ended) throw refuse('turn_failed', 'Claude Code process stopped');
    if (this.active) throw refuse('turn_in_progress', 'A turn is already in progress');
    if (this.runtime.modelPerTurn && !route?.model) throw refuse('model_required', 'Choose a Claude Code model on your Mac.');
    const requestedModel = route?.model || this.selectedModel;
    const requestedEffort = route?.effort ?? null;
    if (this.runtime.modelPerTurn && this.catalog.size) {
      const entry = this.catalog.get(requestedModel);
      if (!entry) throw refuse('model_unavailable', `${requestedModel} is not available on this Claude Code account`);
      if (requestedEffort && entry.efforts.size && !entry.efforts.has(requestedEffort)) {
        throw refuse('effort_unavailable', `${requestedModel} does not offer ${requestedEffort} thinking`);
      }
    }
    if (requestedModel && requestedModel !== this.currentModel) {
      try { await this.control({ subtype: 'set_model', model: requestedModel }); this.currentModel = requestedModel; }
      catch (err) { throw refuse(classifyError(err), err.message); }
    }
    if (requestedEffort && requestedEffort !== this.currentEffort) {
      await this.control({ subtype: 'apply_flag_settings', settings: { effortLevel: requestedEffort } }).catch(() => {});
      this.currentEffort = requestedEffort;
    }
    const turnId = `claude-turn-${++this.nextTurnSeq}`;
    this.active = turnId;
    this.turnText = '';
    this.sawDelta = false;
    this.turnRoutes.set(turnId, { model: requestedModel, effort: requestedEffort, serviceTier: 'default' });
    this.emit('turnCreated', { turnId });
    this.emit('route', { turnId, requested: requestedModel, effort: requestedEffort, serviceTier: 'default' });
    this.emit('configured', { turnId, configured: requestedModel, effort: requestedEffort });
    this.turnTimer = setTimeout(() => {
      if (this.active !== turnId) return;
      this.write({ type: 'control_request', request_id: `int-${this.nextId++}`, request: { subtype: 'interrupt' } });
      this.finishTurn(turnId, 'failed', { message: 'Claude Code turn timed out', code: 'turn_failed' });
    }, 300000);
    this.write({ type: 'user', message: { role: 'user', content: [{ type: 'text', text }] } });
    return { turn: { id: turnId } };
  }

  finishTurn(turnId, status, error) {
    this.endedTurns.add(turnId);
    if (this.endedTurns.size > 100) this.endedTurns.delete(this.endedTurns.values().next().value);
    if (this.active === turnId) this.active = null;
    const turn = { id: turnId, status, error };
    this.emit('turnEnded', turn);
    if (!this.switchingTurns.delete(turnId)) this.emit('done', turn);
  }

  async interruptForModelSwitch() {
    if (!this.active || !this.thread) return {};
    this.switchingTurns.add(this.active);
    this.write({ type: 'control_request', request_id: `int-${this.nextId++}`, request: { subtype: 'interrupt' } });
    return {};
  }

  write(obj) { if (this.child && !this.ended) this.child.stdin.write(JSON.stringify(obj) + '\n'); }

  control(request, timeoutMs = 60000) {
    if (!this.child || this.ended) return Promise.reject(new Error('Claude Code process stopped'));
    const id = `req-${this.nextId++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`Claude Code timeout: ${request.subtype}`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.write({ type: 'control_request', request_id: id, request });
    });
  }

  close() {
    this.closing = true;
    this.mcpToken = null;
    if (this.turnTimer) { clearTimeout(this.turnTimer); this.turnTimer = null; }
    try { this.mcpServer?.close(); } catch {}
    this.mcpServer = null;
    if (this.child && !this.ended) try { this.child.kill('SIGTERM'); } catch {}
  }

  async closeConfirmed(timeoutMs = 3000) {
    this.close();
    if (!this.child || this.ended) return true;
    return new Promise(resolve => {
      const timer = setTimeout(() => { try { this.child.kill('SIGKILL'); } catch {} resolve(this.ended); }, timeoutMs);
      this.child.once('exit', () => { clearTimeout(timer); resolve(true); });
    });
  }
}
