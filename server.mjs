import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import QRCode from 'qrcode';
import { Server as SocketIOServer } from 'socket.io';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.join(__dirname, 'dashboard', 'dist');
const PORT = Number(process.env.PORT || process.env.API_PORT || 3000);
const HOST = '0.0.0.0';
const PKG_VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf-8')).version || '0.43.1';
  } catch {
    return '0.43.1';
  }
})();

// =============================================================================
// In-Memory State (non-persistent demo runtime for imported dashboard)
// =============================================================================

const nowIso = () => new Date().toISOString();
const nowSec = () => Math.floor(Date.now() / 1000);
const uuid = () => crypto.randomUUID();

const AUTH_COOKIE = 'openwa_session';
const browserSessions = new Map(); // cookieToken -> { apiKeyId, role, engineType, scoped, deniedPermissions }

const apiKeys = [
  {
    id: 'key-admin-default',
    name: 'Local Admin Key',
    keyPrefix: 'ow_local',
    role: 'admin',
    isActive: true,
    usageCount: 1,
    lastUsedAt: nowIso(),
    createdAt: nowIso(),
  },
];

const sessions = new Map();
const sessionConfigs = new Map();
const sessionProxies = new Map();
const chatsBySession = new Map();
const messagesBySession = new Map();
const contactsBySession = new Map();
const blockedBySession = new Map();
const groupsBySession = new Map();
const channelsBySession = new Map();
const statusesBySession = new Map();
const webhooksBySession = new Map();
const templatesBySession = new Map();
const automationBySession = new Map();
const batchesBySession = new Map();
const auditLogs = [];
const pluginInstances = new Map();

let savedConfig = {
  database: {
    type: 'sqlite',
    builtIn: false,
    builtInSet: false,
    host: '',
    port: '5432',
    username: '',
    database: 'openwa',
    schema: 'public',
    poolSize: 10,
    sslEnabled: false,
    sslRejectUnauthorized: true,
    passwordSet: false,
  },
  redis: {
    enabled: false,
    builtIn: false,
    builtInSet: false,
    host: 'localhost',
    port: '6379',
    passwordSet: false,
  },
  queue: { enabled: false },
  storage: {
    type: 'local',
    builtIn: false,
    builtInSet: false,
    localPath: './data/media',
    s3Bucket: '',
    s3Region: 'us-east-1',
    s3Endpoint: '',
    s3CredentialsSet: false,
  },
  engine: {
    type: 'baileys',
    headless: true,
    sessionDataPath: './data/sessions',
    browserArgs: '',
  },
};

const plugins = [
  {
    id: 'baileys',
    name: 'Baileys Engine',
    version: '7.3.1',
    type: 'engine',
    description: 'Native WebSocket WhatsApp engine adapter.',
    author: 'OpenWA',
    status: 'enabled',
    config: {},
    builtIn: true,
    provides: ['engine'],
    ingressCapable: false,
    sessionScoped: false,
    activeSessions: ['*'],
    loadedAt: nowIso(),
    enabledAt: nowIso(),
  },
  {
    id: 'storage-local',
    name: 'Local Storage',
    version: '1.0.0',
    type: 'storage',
    description: 'Local filesystem media storage adapter.',
    author: 'OpenWA',
    status: 'enabled',
    config: { path: './data/media' },
    builtIn: true,
    provides: ['storage'],
    ingressCapable: false,
    sessionScoped: false,
    activeSessions: ['*'],
    loadedAt: nowIso(),
    enabledAt: nowIso(),
  },
];

function ensureSessionMaps(id) {
  if (!sessionConfigs.has(id)) {
    sessionConfigs.set(id, {
      autoRejectCalls: false,
      maxReconnectAttempts: null,
      reconnectBaseDelay: 3000,
      linkPreview: true,
      quietHours: false,
      minGapMs: null,
      maxPerHour: null,
    });
  }
  if (!sessionProxies.has(id)) {
    sessionProxies.set(id, { enabled: false, proxyType: null, proxyHost: null, hasCredentials: false });
  }
  if (!chatsBySession.has(id)) chatsBySession.set(id, []);
  if (!messagesBySession.has(id)) messagesBySession.set(id, []);
  if (!contactsBySession.has(id)) contactsBySession.set(id, []);
  if (!blockedBySession.has(id)) blockedBySession.set(id, new Set());
  if (!groupsBySession.has(id)) groupsBySession.set(id, []);
  if (!channelsBySession.has(id)) channelsBySession.set(id, []);
  if (!statusesBySession.has(id)) statusesBySession.set(id, []);
  if (!webhooksBySession.has(id)) webhooksBySession.set(id, []);
  if (!templatesBySession.has(id)) templatesBySession.set(id, []);
  if (!automationBySession.has(id)) automationBySession.set(id, []);
  if (!batchesBySession.has(id)) batchesBySession.set(id, new Map());
}

function recordAudit(req, action, severity = 'info', sessionId = null, statusCode = 200, errorMessage = null, metadata = null) {
  const session = sessionId ? sessions.get(sessionId) : null;
  auditLogs.unshift({
    id: uuid(),
    action,
    severity,
    apiKeyId: req?.auth?.apiKeyId ?? null,
    apiKeyName: req?.auth ? 'Local Admin Key' : null,
    sessionId,
    sessionName: session?.name ?? null,
    ipAddress: req?.ip ?? '127.0.0.1',
    userAgent: req?.headers?.['user-agent'] ?? null,
    method: req?.method ?? null,
    path: req?.originalUrl ?? null,
    statusCode,
    errorMessage,
    metadata,
    createdAt: nowIso(),
  });
  if (auditLogs.length > 500) auditLogs.length = 500;
}

// Seed one default local session so the UI is immediately usable in the preview environment.
const DEFAULT_SESSION_ID = 'default';
sessions.set(DEFAULT_SESSION_ID, {
  id: DEFAULT_SESSION_ID,
  name: 'default',
  status: 'ready',
  engineLoaded: true,
  phone: null,
  pushName: 'OpenWA Local Session',
  connectedAt: nowIso(),
  lastActive: nowIso(),
  createdAt: nowIso(),
  updatedAt: nowIso(),
  lastError: null,
  restriction: null,
});
ensureSessionMaps(DEFAULT_SESSION_ID);

// =============================================================================
// Express + Socket.IO Setup
// =============================================================================

const app = express();
const server = http.createServer(app);
const io = new SocketIOServer(server, {
  cors: { origin: true, credentials: true },
});

const eventsNs = io.of('/events');
eventsNs.on('connection', socket => {
  socket.on('message', frame => {
    if (!frame || typeof frame !== 'object') return;
    if (frame.type === 'subscribe') {
      const sessionId = String(frame.sessionId || '*');
      const events = Array.isArray(frame.events) ? frame.events : [];
      socket.join(`session:${sessionId}`);
      socket.emit('message', {
        type: 'subscribed',
        sessionId,
        events,
        requestId: frame.requestId,
      });
    } else if (frame.type === 'unsubscribe') {
      const sessionId = String(frame.sessionId || '*');
      socket.leave(`session:${sessionId}`);
      socket.emit('message', {
        type: 'unsubscribed',
        sessionId,
        requestId: frame.requestId,
      });
    } else if (frame.type === 'ping') {
      socket.emit('message', { type: 'pong', requestId: frame.requestId });
    }
  });
});

function emitEvent(event, sessionId, data) {
  const envelope = {
    type: 'event',
    timestamp: nowIso(),
    payload: { event, sessionId, data },
  };
  eventsNs.to(`session:${sessionId}`).to('session:*').emit('message', envelope);
}

app.set('trust proxy', 1);
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

function parseCookies(header) {
  const result = {};
  if (!header || typeof header !== 'string') return result;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

function getAuthSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[AUTH_COOKIE];
  if (!token) return null;
  return browserSessions.get(token) ?? null;
}

function setAuthCookie(req, res, token) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const attrs = [
    `${AUTH_COOKIE}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
    ...(isHttps ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearAuthCookie(req, res) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const attrs = [
    `${AUTH_COOKIE}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    isHttps ? 'SameSite=None' : 'SameSite=Lax',
    ...(isHttps ? ['Secure'] : []),
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function requireAuth(req, res, next) {
  const auth = getAuthSession(req);
  if (!auth) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  req.auth = auth;
  next();
}

function paginate(items, query) {
  const limit = Math.min(Math.max(Number(query.limit) || 1000, 1), 1000);
  const offset = Math.max(Number(query.offset) || 0, 0);
  return items.slice(offset, offset + limit);
}

function buildSessionStats() {
  const list = [...sessions.values()];
  const byStatus = {};
  let active = 0;
  let ready = 0;
  let disconnected = 0;
  for (const s of list) {
    byStatus[s.status] = (byStatus[s.status] || 0) + 1;
    if (s.engineLoaded) active += 1;
    if (s.status === 'ready') ready += 1;
    if (s.status === 'disconnected') disconnected += 1;
  }
  const mem = process.memoryUsage();
  return {
    total: list.length,
    active,
    ready,
    disconnected,
    byStatus,
    memoryUsage: { heapUsed: mem.heapUsed, heapTotal: mem.heapTotal, rss: mem.rss },
  };
}

// =============================================================================
// Public Health & Auth Routes
// =============================================================================

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    timestamp: nowIso(),
    version: PKG_VERSION,
    details: {
      database: { status: 'in-memory' },
      redis: { status: 'disabled' },
      queue: { status: 'disabled' },
    },
  });
});

app.get('/api/health/ready', (_req, res) => {
  res.json({
    status: 'ok',
    details: {
      database: { status: 'up' },
    },
  });
});

app.post('/api/auth/session', (req, res) => {
  const key = String(req.headers['x-api-key'] || '').trim();
  if (!key) {
    return res.status(401).json({ message: 'API key is required' });
  }
  const token = uuid();
  const auth = {
    apiKeyId: 'key-admin-default',
    role: 'admin',
    engineType: savedConfig.engine.type || 'baileys',
    scoped: false,
    deniedPermissions: [],
  };
  browserSessions.set(token, auth);
  setAuthCookie(req, res, token);
  req.auth = auth;
  recordAudit(req, 'auth.session.create', 'info', null, 200);
  res.json({ valid: true, ...auth });
});

app.get('/api/auth/session', (req, res) => {
  const auth = getAuthSession(req);
  if (!auth) {
    return res.status(401).json({ valid: false, message: 'No active session' });
  }
  res.json({ valid: true, ...auth });
});

app.delete('/api/auth/session', (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[AUTH_COOKIE];
  if (token) browserSessions.delete(token);
  clearAuthCookie(req, res);
  res.json({ ok: true });
});

// =============================================================================
// Protected API Routes
// =============================================================================

const api = express.Router();
api.use(requireAuth);

// --- API Keys ---
api.get('/auth/api-keys', (_req, res) => res.json(apiKeys));

api.post('/auth/api-keys', (req, res) => {
  const plain = `ow_${crypto.randomBytes(18).toString('base64url')}`;
  const entry = {
    id: uuid(),
    name: String(req.body?.name || 'API Key'),
    keyPrefix: plain.slice(0, 10),
    role: req.body?.role || 'operator',
    allowedIps: req.body?.allowedIps,
    allowedSessions: req.body?.allowedSessions,
    allowedChats: req.body?.allowedChats,
    deniedPermissions: req.body?.deniedPermissions ?? [],
    isActive: true,
    expiresAt: req.body?.expiresAt,
    usageCount: 0,
    createdAt: nowIso(),
  };
  apiKeys.unshift(entry);
  recordAudit(req, 'apikey.create', 'info', null, 201, null, { id: entry.id, name: entry.name });
  res.status(201).json({ ...entry, apiKey: plain });
});

api.put('/auth/api-keys/:id', (req, res) => {
  const entry = apiKeys.find(k => k.id === req.params.id);
  if (!entry) return res.status(404).json({ message: 'API key not found' });
  for (const field of ['name', 'role', 'allowedIps', 'allowedSessions', 'allowedChats', 'deniedPermissions']) {
    if (req.body && Object.hasOwn(req.body, field)) entry[field] = req.body[field];
  }
  if (req.body && Object.hasOwn(req.body, 'expiresAt')) {
    entry.expiresAt = req.body.expiresAt === null ? undefined : req.body.expiresAt;
  }
  res.json(entry);
});

api.post('/auth/api-keys/:id/revoke', (req, res) => {
  const entry = apiKeys.find(k => k.id === req.params.id);
  if (!entry) return res.status(404).json({ message: 'API key not found' });
  entry.isActive = false;
  res.json(entry);
});

api.delete('/auth/api-keys/:id', (req, res) => {
  const idx = apiKeys.findIndex(k => k.id === req.params.id);
  if (idx === -1) return res.status(404).json({ message: 'API key not found' });
  apiKeys.splice(idx, 1);
  res.status(204).end();
});

// --- Sessions ---
api.get('/sessions/stats/overview', (_req, res) => {
  res.json(buildSessionStats());
});

api.get('/sessions', (req, res) => {
  res.json(paginate([...sessions.values()], req.query));
});

api.post('/sessions', (req, res) => {
  const name = String(req.body?.name || '').trim() || `session-${sessions.size + 1}`;
  const id = name.toLowerCase().replace(/[^a-z0-9-_]+/g, '-') || uuid();
  if (sessions.has(id)) {
    return res.status(409).json({ message: `Session "${name}" already exists` });
  }
  const session = {
    id,
    name,
    status: 'created',
    engineLoaded: false,
    phone: null,
    pushName: null,
    connectedAt: null,
    lastActive: nowIso(),
    createdAt: nowIso(),
    updatedAt: nowIso(),
    lastError: null,
    restriction: null,
  };
  sessions.set(id, session);
  ensureSessionMaps(id);
  if (req.body?.proxyUrl) {
    sessionProxies.set(id, {
      enabled: true,
      proxyType: 'http',
      proxyHost: req.body.proxyUrl,
      hasCredentials: false,
    });
  }
  recordAudit(req, 'session.create', 'info', id, 201);
  emitEvent('session.status', id, { status: session.status });
  res.status(201).json(session);
});

api.get('/sessions/:id', (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) return res.status(404).json({ message: 'Session not found' });
  res.json(session);
});

api.delete('/sessions/:id', (req, res) => {
  const id = req.params.id;
  if (!sessions.has(id)) return res.status(404).json({ message: 'Session not found' });
  sessions.delete(id);
  sessionConfigs.delete(id);
  sessionProxies.delete(id);
  chatsBySession.delete(id);
  messagesBySession.delete(id);
  contactsBySession.delete(id);
  blockedBySession.delete(id);
  groupsBySession.delete(id);
  channelsBySession.delete(id);
  statusesBySession.delete(id);
  webhooksBySession.delete(id);
  templatesBySession.delete(id);
  automationBySession.delete(id);
  batchesBySession.delete(id);
  recordAudit(req, 'session.delete', 'info', id, 204);
  res.status(204).end();
});

api.get('/sessions/:id/config', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  res.json(sessionConfigs.get(req.params.id));
});

api.patch('/sessions/:id/config', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const current = sessionConfigs.get(req.params.id);
  const next = { ...current, ...(req.body || {}) };
  sessionConfigs.set(req.params.id, next);
  res.json(next);
});

api.get('/sessions/:id/proxy', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  res.json(sessionProxies.get(req.params.id));
});

api.patch('/sessions/:id/proxy', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const proxyUrl = req.body?.proxyUrl;
  const next = proxyUrl
    ? { enabled: true, proxyType: 'http', proxyHost: String(proxyUrl), hasCredentials: false }
    : { enabled: false, proxyType: null, proxyHost: null, hasCredentials: false };
  sessionProxies.set(req.params.id, next);
  res.json(next);
});

function updateSessionStatus(id, status, engineLoaded) {
  const session = sessions.get(id);
  if (!session) return null;
  session.status = status;
  session.engineLoaded = engineLoaded;
  session.updatedAt = nowIso();
  session.lastActive = nowIso();
  if (status === 'ready') session.connectedAt = session.connectedAt || nowIso();
  emitEvent('session.status', id, { status });
  return session;
}

api.post('/sessions/:id/start', (req, res) => {
  const next = updateSessionStatus(req.params.id, req.query.relink === 'true' ? 'qr_ready' : 'ready', true);
  if (!next) return res.status(404).json({ message: 'Session not found' });
  recordAudit(req, 'session.start', 'info', req.params.id, 200);
  res.json(next);
});

api.post('/sessions/:id/stop', (req, res) => {
  const next = updateSessionStatus(req.params.id, 'disconnected', false);
  if (!next) return res.status(404).json({ message: 'Session not found' });
  recordAudit(req, 'session.stop', 'info', req.params.id, 200);
  res.json(next);
});

api.post('/sessions/:id/logout', (req, res) => {
  const next = updateSessionStatus(req.params.id, 'disconnected', false);
  if (!next) return res.status(404).json({ message: 'Session not found' });
  recordAudit(req, 'session.logout', 'info', req.params.id, 200);
  res.json(next);
});

api.post('/sessions/:id/force-kill', (req, res) => {
  const next = updateSessionStatus(req.params.id, 'disconnected', false);
  if (!next) return res.status(404).json({ message: 'Session not found' });
  recordAudit(req, 'session.force_kill', 'warn', req.params.id, 200);
  res.json(next);
});

api.get('/sessions/:id/qr', async (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) return res.status(404).json({ message: 'Session not found' });
  const qrPayload = `openwa-demo:${session.id}:${Date.now()}`;
  const qrCode = await QRCode.toDataURL(qrPayload);
  res.json({ qrCode, status: session.status });
});

api.post('/sessions/:id/pairing-code', (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) return res.status(404).json({ message: 'Session not found' });
  const code = `${crypto.randomBytes(2).toString('hex').toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  res.json({ pairingCode: code, status: session.status });
});

// --- Chats ---
api.get('/sessions/:id/chats', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  res.json(paginate(chatsBySession.get(req.params.id), req.query));
});

function mutateChat(req, res, mutator) {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const chats = chatsBySession.get(req.params.id);
  const chat = chats.find(c => c.id === req.body?.chatId);
  if (chat) {
    mutator(chat);
    emitEvent('chat.update', req.params.id, {
      chatId: chat.id,
      muted: chat.muted,
      muteExpiration: chat.muteExpiration,
      archived: chat.archived,
      changedAt: Date.now(),
    });
  }
  res.json({ success: true });
}

api.post('/sessions/:id/chats/read', (req, res) => mutateChat(req, res, c => { c.unreadCount = 0; }));
api.post('/sessions/:id/chats/unread', (req, res) => mutateChat(req, res, c => { c.unreadCount = Math.max(c.unreadCount, 1); }));
api.post('/sessions/:id/chats/archive', (req, res) => mutateChat(req, res, c => { c.archived = Boolean(req.body?.archive); }));
api.post('/sessions/:id/chats/pin', (req, res) => mutateChat(req, res, c => { c.pinned = Boolean(req.body?.pin); }));
api.post('/sessions/:id/chats/mute', (req, res) => mutateChat(req, res, c => {
  c.muted = req.body?.muteUntil != null;
  c.muteExpiration = req.body?.muteUntil ?? undefined;
}));
api.post('/sessions/:id/chats/delete', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  chatsBySession.set(req.params.id, chatsBySession.get(req.params.id).filter(c => c.id !== req.body?.chatId));
  messagesBySession.set(req.params.id, messagesBySession.get(req.params.id).filter(m => m.chatId !== req.body?.chatId));
  res.json({ success: true });
});
api.delete('/sessions/:id/chats/:chatId/messages', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  messagesBySession.set(req.params.id, messagesBySession.get(req.params.id).filter(m => m.chatId !== req.params.chatId));
  res.json({ success: true });
});

// --- Messages ---
function ensureChat(sessionId, chatId, preview, type = 'text', fromMe = true) {
  ensureSessionMaps(sessionId);
  const chats = chatsBySession.get(sessionId);
  let chat = chats.find(c => c.id === chatId);
  const ts = nowSec();
  if (!chat) {
    const isGroup = chatId.endsWith('@g.us');
    chat = {
      id: chatId,
      name: chatId.replace(/@.*/, ''),
      isGroup,
      kind: isGroup ? 'group' : 'individual',
      unreadCount: 0,
      timestamp: ts,
      lastMessage: preview,
      lastMessageType: type,
      lastMessageFromMe: fromMe,
      archived: false,
      pinned: false,
      muted: false,
    };
    chats.unshift(chat);
  } else {
    chat.timestamp = ts;
    chat.lastMessage = preview;
    chat.lastMessageType = type;
    chat.lastMessageFromMe = fromMe;
  }
  return chat;
}

function storeMessage(sessionId, { chatId, body, type = 'text', direction = 'outgoing', metadata }) {
  ensureSessionMaps(sessionId);
  const ts = nowSec();
  const id = uuid();
  const msg = {
    id,
    waMessageId: id,
    chatId,
    from: direction === 'outgoing' ? sessionId : chatId,
    to: direction === 'outgoing' ? chatId : sessionId,
    body: body || '',
    type,
    direction,
    status: 'sent',
    timestamp: ts,
    createdAt: nowIso(),
    metadata,
  };
  messagesBySession.get(sessionId).push(msg);
  ensureChat(sessionId, chatId, body || `[${type}]`, type, direction === 'outgoing');
  emitEvent(direction === 'outgoing' ? 'message.sent' : 'message.received', sessionId, msg);
  return { msg, response: { messageId: id, timestamp: ts } };
}

api.get('/sessions/:id/messages', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const chatId = req.query.chatId ? String(req.query.chatId) : null;
  const all = messagesBySession.get(req.params.id).filter(m => !chatId || m.chatId === chatId);
  const sorted = [...all].sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
  const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 1000);
  const offset = Math.max(Number(req.query.offset) || 0, 0);
  res.json({ messages: sorted.slice(offset, offset + limit), total: sorted.length });
});

api.get('/sessions/:id/messages/:chatId/history', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const list = messagesBySession
    .get(req.params.id)
    .filter(m => m.chatId === req.params.chatId)
    .map(m => ({
      id: m.id,
      chatId: m.chatId,
      from: m.from,
      to: m.to,
      body: m.body,
      type: m.type,
      timestamp: m.timestamp,
      fromMe: m.direction === 'outgoing',
      isGroup: m.chatId.endsWith('@g.us'),
      kind: m.chatId.endsWith('@g.us') ? 'group' : 'individual',
    }));
  res.json(list);
});

api.post('/sessions/:id/messages/send-text', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, { chatId: String(req.body?.chatId || ''), body: String(req.body?.text || ''), type: 'text' });
  res.json(response);
});

for (const kind of ['image', 'video', 'audio', 'document', 'sticker']) {
  api.post(`/sessions/:id/messages/send-${kind}`, (req, res) => {
    if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
    const { response } = storeMessage(req.params.id, {
      chatId: String(req.body?.chatId || ''),
      body: String(req.body?.caption || ''),
      type: kind,
      metadata: { media: { mimetype: req.body?.mimetype || 'application/octet-stream', filename: req.body?.filename, data: req.body?.base64 } },
    });
    res.json(response);
  });
}

api.post('/sessions/:id/messages/send-location', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.chatId || ''),
    body: req.body?.description || `${req.body?.latitude}, ${req.body?.longitude}`,
    type: 'location',
  });
  res.json(response);
});

api.post('/sessions/:id/messages/send-contact', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.chatId || ''),
    body: `${req.body?.contactName || ''} (${req.body?.contactNumber || ''})`,
    type: 'contact',
  });
  res.json(response);
});

api.post('/sessions/:id/messages/send-poll', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.chatId || ''),
    body: String(req.body?.name || ''),
    type: 'poll',
    metadata: { poll: { name: req.body?.name || '', options: req.body?.options || [], allowMultipleAnswers: Boolean(req.body?.allowMultipleAnswers) } },
  });
  res.json(response);
});

api.post('/sessions/:id/messages/forward', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const orig = messagesBySession.get(req.params.id).find(m => m.id === req.body?.messageId);
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.toChatId || ''),
    body: orig?.body || '',
    type: orig?.type || 'text',
  });
  res.json(response);
});

api.post('/sessions/:id/messages/reply', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.chatId || ''),
    body: String(req.body?.text || ''),
    type: 'text',
    metadata: { quotedMessage: { id: String(req.body?.quotedMessageId || ''), body: '' } },
  });
  res.json(response);
});

api.post('/sessions/:id/messages/click-button', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  const { response } = storeMessage(req.params.id, {
    chatId: String(req.body?.chatId || ''),
    body: String(req.body?.text || req.body?.buttonId || ''),
    type: 'text',
  });
  res.json(response);
});

api.post('/sessions/:id/messages/react', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const msg = messagesBySession.get(req.params.id).find(m => m.id === req.body?.messageId);
  if (msg) {
    msg.metadata = msg.metadata || {};
    msg.metadata.reactions = msg.metadata.reactions || {};
    if (req.body?.emoji) msg.metadata.reactions[req.params.id] = req.body.emoji;
    else delete msg.metadata.reactions[req.params.id];
    emitEvent('message.reaction', req.params.id, {
      messageId: msg.id,
      chatId: msg.chatId,
      reaction: req.body?.emoji || '',
      senderId: req.params.id,
      reactions: msg.metadata.reactions,
    });
  }
  res.status(204).end();
});

api.post('/sessions/:id/messages/delete', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const list = messagesBySession.get(req.params.id);
  const idx = list.findIndex(m => m.id === req.body?.messageId);
  if (idx !== -1) list.splice(idx, 1);
  res.status(204).end();
});

api.post('/sessions/:id/messages/send-bulk', (req, res) => {
  if (!sessions.has(req.params.id)) return res.status(404).json({ message: 'Session not found' });
  ensureSessionMaps(req.params.id);
  const items = Array.isArray(req.body?.messages) ? req.body.messages : [];
  const batchId = req.body?.batchId || uuid();
  const results = items.map(item => {
    const text = item.content?.text || item.content?.caption || '';
    const { response } = storeMessage(req.params.id, { chatId: item.chatId, body: text, type: item.type || 'text' });
    return { chatId: item.chatId, status: 'sent', messageId: response.messageId, sentAt: nowIso() };
  });
  const batch = {
    batchId,
    status: 'completed',
    progress: { total: items.length, sent: results.length, failed: 0, pending: 0, cancelled: 0 },
    results,
    startedAt: nowIso(),
    completedAt: nowIso(),
  };
  batchesBySession.get(req.params.id).set(batchId, batch);
  res.status(202).json({
    batchId,
    status: 'processing',
    totalMessages: items.length,
    statusUrl: `/api/sessions/${req.params.id}/messages/batch/${batchId}`,
  });
});

api.get('/sessions/:id/messages/batch/:batchId', (req, res) => {
  ensureSessionMaps(req.params.id);
  const batch = batchesBySession.get(req.params.id).get(req.params.batchId);
  if (!batch) return res.status(404).json({ message: 'Batch not found' });
  res.json(batch);
});

api.post('/sessions/:id/messages/batch/:batchId/cancel', (req, res) => {
  ensureSessionMaps(req.params.id);
  const batch = batchesBySession.get(req.params.id).get(req.params.batchId);
  if (!batch) return res.status(404).json({ message: 'Batch not found' });
  batch.status = 'cancelled';
  res.json({ batchId: batch.batchId, status: batch.status, progress: batch.progress });
});

api.get('/sessions/:id/messages/:chatId/:messageId/media', (_req, res) => {
  res.status(404).json({ message: 'Media not available in local preview' });
});

api.post('/sessions/:id/messages/:chatId/:messageId/media', (_req, res) => {
  res.status(404).json({ message: 'Media fetch not available in local preview' });
});

// --- Groups ---
api.get('/sessions/:id/groups', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(paginate(groupsBySession.get(req.params.id), req.query));
});
api.post('/sessions/:id/groups', (req, res) => {
  ensureSessionMaps(req.params.id);
  const group = {
    id: `${Date.now()}@g.us`,
    name: String(req.body?.name || 'New Group'),
    description: '',
    participants: (req.body?.participants || []).map(p => ({ id: p, number: String(p).replace(/@.*/, ''), isAdmin: false, isSuperAdmin: false })),
    createdAt: nowSec(),
  };
  groupsBySession.get(req.params.id).push(group);
  res.status(201).json({ id: group.id, name: group.name });
});
api.get('/sessions/:id/groups/:groupId', (req, res) => {
  ensureSessionMaps(req.params.id);
  const group = groupsBySession.get(req.params.id).find(g => g.id === req.params.groupId);
  if (!group) return res.status(404).json({ message: 'Group not found' });
  res.json(group);
});
api.put('/sessions/:id/groups/:groupId/subject', (req, res) => {
  ensureSessionMaps(req.params.id);
  const group = groupsBySession.get(req.params.id).find(g => g.id === req.params.groupId);
  if (group) group.name = String(req.body?.subject || group.name);
  res.json({ success: true, message: 'Updated' });
});
api.put('/sessions/:id/groups/:groupId/description', (req, res) => {
  ensureSessionMaps(req.params.id);
  const group = groupsBySession.get(req.params.id).find(g => g.id === req.params.groupId);
  if (group) group.description = String(req.body?.description || '');
  res.json({ success: true, message: 'Updated' });
});
api.put('/sessions/:id/groups/:groupId/picture', (_req, res) => res.json({ success: true, message: 'Updated' }));
api.post('/sessions/:id/groups/:groupId/participants', (_req, res) => res.json({ success: true, message: 'Updated', results: [] }));
api.delete('/sessions/:id/groups/:groupId/participants', (_req, res) => res.json({ success: true, message: 'Updated', results: [] }));
api.post('/sessions/:id/groups/:groupId/participants/promote', (_req, res) => res.json({ success: true, message: 'Updated', results: [] }));
api.post('/sessions/:id/groups/:groupId/participants/demote', (_req, res) => res.json({ success: true, message: 'Updated', results: [] }));
api.post('/sessions/:id/groups/:groupId/leave', (req, res) => {
  ensureSessionMaps(req.params.id);
  groupsBySession.set(req.params.id, groupsBySession.get(req.params.id).filter(g => g.id !== req.params.groupId));
  res.json({ success: true, message: 'Left group' });
});

// --- Contacts ---
api.get('/sessions/:id/contacts', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(paginate(contactsBySession.get(req.params.id), req.query));
});
api.get('/sessions/:id/contacts/blocked', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json([...blockedBySession.get(req.params.id)]);
});
api.get('/sessions/:id/contacts/check/:number', (req, res) => {
  const digits = String(req.params.number || '').replace(/\D+/g, '');
  res.json({ number: digits, exists: digits.length >= 7, whatsappId: digits.length >= 7 ? `${digits}@c.us` : null });
});
api.get('/sessions/:id/contacts/profile-pictures', (req, res) => {
  const ids = String(req.query.ids || '').split(',').filter(Boolean);
  const pictures = {};
  for (const id of ids) pictures[id] = null;
  res.json({ pictures });
});
api.get('/sessions/:id/contacts/:contactId/profile-picture', (_req, res) => res.json({ url: null }));
api.get('/sessions/:id/contacts/:contactId/phone', (req, res) => {
  const digits = String(req.params.contactId || '').replace(/@.*/, '');
  res.json({ contactId: req.params.contactId, phone: /^\d+$/.test(digits) ? digits : null });
});
api.put('/sessions/:id/contacts/:contactId', (req, res) => {
  ensureSessionMaps(req.params.id);
  const contacts = contactsBySession.get(req.params.id);
  const fullName = [req.body?.firstName, req.body?.lastName].filter(Boolean).join(' ').trim();
  const existing = contacts.find(c => c.id === req.params.contactId);
  if (existing) existing.name = fullName;
  else {
    contacts.push({
      id: req.params.contactId,
      name: fullName,
      number: req.params.contactId.replace(/@.*/, ''),
      isMyContact: true,
      isBlocked: false,
    });
  }
  res.json({ success: true });
});
api.post('/sessions/:id/contacts/:contactId/block', (req, res) => {
  ensureSessionMaps(req.params.id);
  blockedBySession.get(req.params.id).add(req.params.contactId);
  res.json({ success: true });
});
api.delete('/sessions/:id/contacts/:contactId/block', (req, res) => {
  ensureSessionMaps(req.params.id);
  blockedBySession.get(req.params.id).delete(req.params.contactId);
  res.json({ success: true });
});

// --- Channels & Status ---
api.get('/sessions/:id/channels', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(channelsBySession.get(req.params.id));
});
api.get('/sessions/:id/channels/:channelId/messages', (_req, res) => res.json([]));
api.get('/sessions/:id/status', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json({ statuses: statusesBySession.get(req.params.id) });
});
api.post('/sessions/:id/status/send-text', (req, res) => {
  ensureSessionMaps(req.params.id);
  const item = {
    id: uuid(),
    contact: { id: req.params.id, name: 'You' },
    type: 'text',
    caption: req.body?.text || '',
    backgroundColor: req.body?.backgroundColor,
    font: req.body?.font,
    timestamp: nowIso(),
    expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
  };
  statusesBySession.get(req.params.id).unshift(item);
  res.json({ success: true, id: item.id });
});
api.post('/sessions/:id/status/send-image', (req, res) => {
  ensureSessionMaps(req.params.id);
  const item = {
    id: uuid(),
    contact: { id: req.params.id, name: 'You' },
    type: 'image',
    caption: req.body?.caption || '',
    timestamp: nowIso(),
    expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
  };
  statusesBySession.get(req.params.id).unshift(item);
  res.json({ success: true, id: item.id });
});

// --- Webhooks ---
api.get('/webhooks', (req, res) => {
  const all = [...webhooksBySession.values()].flat();
  res.json(paginate(all, req.query));
});
api.get('/sessions/:id/webhooks', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(webhooksBySession.get(req.params.id));
});
api.post('/sessions/:id/webhooks', (req, res) => {
  ensureSessionMaps(req.params.id);
  const webhook = {
    id: uuid(),
    sessionId: req.params.id,
    url: String(req.body?.url || ''),
    events: Array.isArray(req.body?.events) ? req.body.events : [],
    filters: req.body?.filters ?? null,
    active: true,
    retryCount: 3,
    lastTriggeredAt: null,
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
  webhooksBySession.get(req.params.id).unshift(webhook);
  recordAudit(req, 'webhook.create', 'info', req.params.id, 201);
  res.status(201).json(webhook);
});
api.put('/sessions/:id/webhooks/:wid', (req, res) => {
  ensureSessionMaps(req.params.id);
  const list = webhooksBySession.get(req.params.id);
  const wh = list.find(w => w.id === req.params.wid);
  if (!wh) return res.status(404).json({ message: 'Webhook not found' });
  for (const field of ['url', 'events', 'active', 'filters']) {
    if (req.body && Object.hasOwn(req.body, field)) wh[field] = req.body[field];
  }
  wh.updatedAt = nowIso();
  res.json(wh);
});
api.delete('/sessions/:id/webhooks/:wid', (req, res) => {
  ensureSessionMaps(req.params.id);
  webhooksBySession.set(req.params.id, webhooksBySession.get(req.params.id).filter(w => w.id !== req.params.wid));
  res.status(204).end();
});
api.post('/sessions/:id/webhooks/:wid/test', (_req, res) => {
  res.json({ success: true, statusCode: 200 });
});

// --- Templates ---
api.get('/sessions/:id/templates', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(templatesBySession.get(req.params.id));
});
api.post('/sessions/:id/templates', (req, res) => {
  ensureSessionMaps(req.params.id);
  const tpl = {
    id: uuid(),
    sessionId: req.params.id,
    name: String(req.body?.name || ''),
    body: String(req.body?.body || ''),
    header: req.body?.header ?? null,
    footer: req.body?.footer ?? null,
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
  templatesBySession.get(req.params.id).unshift(tpl);
  res.status(201).json(tpl);
});
api.put('/sessions/:id/templates/:tid', (req, res) => {
  ensureSessionMaps(req.params.id);
  const tpl = templatesBySession.get(req.params.id).find(t => t.id === req.params.tid);
  if (!tpl) return res.status(404).json({ message: 'Template not found' });
  for (const field of ['name', 'body', 'header', 'footer']) {
    if (req.body && Object.hasOwn(req.body, field)) tpl[field] = req.body[field];
  }
  tpl.updatedAt = nowIso();
  res.json(tpl);
});
api.delete('/sessions/:id/templates/:tid', (req, res) => {
  ensureSessionMaps(req.params.id);
  templatesBySession.set(req.params.id, templatesBySession.get(req.params.id).filter(t => t.id !== req.params.tid));
  res.status(204).end();
});

// --- Automation Rules ---
api.get('/sessions/:id/automation-rules', (req, res) => {
  ensureSessionMaps(req.params.id);
  res.json(automationBySession.get(req.params.id));
});
api.post('/sessions/:id/automation-rules', (req, res) => {
  ensureSessionMaps(req.params.id);
  const rule = {
    id: uuid(),
    sessionId: req.params.id,
    name: String(req.body?.name || ''),
    enabled: req.body?.enabled !== false,
    conditions: req.body?.conditions ?? null,
    replyText: String(req.body?.replyText || ''),
    cooldownSeconds: Number.isFinite(Number(req.body?.cooldownSeconds)) ? Number(req.body.cooldownSeconds) : 60,
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
  automationBySession.get(req.params.id).unshift(rule);
  res.status(201).json(rule);
});
api.put('/sessions/:id/automation-rules/:rid', (req, res) => {
  ensureSessionMaps(req.params.id);
  const rule = automationBySession.get(req.params.id).find(r => r.id === req.params.rid);
  if (!rule) return res.status(404).json({ message: 'Rule not found' });
  for (const field of ['name', 'enabled', 'conditions', 'replyText', 'cooldownSeconds']) {
    if (req.body && Object.hasOwn(req.body, field)) rule[field] = req.body[field];
  }
  rule.updatedAt = nowIso();
  res.json(rule);
});
api.delete('/sessions/:id/automation-rules/:rid', (req, res) => {
  ensureSessionMaps(req.params.id);
  automationBySession.set(req.params.id, automationBySession.get(req.params.id).filter(r => r.id !== req.params.rid));
  res.status(204).end();
});

// --- Audit Logs ---
api.get('/audit', (req, res) => {
  const action = req.query.action ? String(req.query.action) : '';
  const severity = req.query.severity ? String(req.query.severity) : '';
  const filtered = auditLogs.filter(log => (!action || log.action.includes(action)) && (!severity || log.severity === severity));
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 200);
  const offset = Math.max(Number(req.query.offset) || 0, 0);
  res.json({ data: filtered.slice(offset, offset + limit), total: filtered.length });
});

// --- Search ---
api.get('/search', (req, res) => {
  const t0 = Date.now();
  const q = String(req.query.q || '').trim().toLowerCase();
  const hits = [];
  if (q) {
    for (const [sessionId, list] of messagesBySession.entries()) {
      if (req.query.sessionId && req.query.sessionId !== sessionId) continue;
      for (const m of list) {
        if (m.body && m.body.toLowerCase().includes(q)) {
          hits.push({
            messageId: m.id,
            waMessageId: m.waMessageId || m.id,
            sessionId,
            chatId: m.chatId,
            body: m.body,
            snippet: m.body,
            timestamp: m.timestamp || nowSec(),
            type: m.type,
            direction: m.direction,
            from: m.from,
          });
        }
      }
    }
  }
  const offset = Math.max(Number(req.query.offset) || 0, 0);
  const limit = Math.min(Math.max(Number(req.query.limit) || 20, 1), 100);
  res.json({ hits: hits.slice(offset, offset + limit), total: hits.length, tookMs: Date.now() - t0, provider: 'in-memory' });
});

// --- Stats ---
api.get('/stats/overview', (_req, res) => {
  const s = buildSessionStats();
  const allMessages = [...messagesBySession.values()].flat();
  const startOfDay = new Date();
  startOfDay.setHours(0, 0, 0, 0);
  const daySec = Math.floor(startOfDay.getTime() / 1000);
  let sent = 0;
  let received = 0;
  let failed = 0;
  let todaySent = 0;
  let todayReceived = 0;
  for (const m of allMessages) {
    if (m.status === 'failed') failed += 1;
    if (m.direction === 'outgoing') {
      sent += 1;
      if ((m.timestamp || 0) >= daySec) todaySent += 1;
    } else {
      received += 1;
      if ((m.timestamp || 0) >= daySec) todayReceived += 1;
    }
  }
  res.json({
    sessions: { active: s.active, total: s.total, byStatus: s.byStatus },
    messages: { sent, received, failed, today: { sent: todaySent, received: todayReceived } },
  });
});

api.get('/stats/messages', (req, res) => {
  const period = String(req.query.period || '7d');
  const buckets = period === '24h' ? 24 : period === '30d' ? 30 : 7;
  const stepMs = period === '24h' ? 3_600_000 : 86_400_000;
  const now = Date.now();
  const timeSeries = Array.from({ length: buckets }, (_, i) => ({
    timestamp: new Date(now - (buckets - 1 - i) * stepMs).toISOString(),
    sent: 0,
    received: 0,
  }));
  const byType = {};
  const bySession = [];
  const chatCounts = new Map();
  for (const [sessionId, session] of sessions.entries()) {
    const msgs = messagesBySession.get(sessionId) || [];
    let sSent = 0;
    let sRecv = 0;
    for (const m of msgs) {
      byType[m.type] = (byType[m.type] || 0) + 1;
      if (m.direction === 'outgoing') sSent += 1;
      else sRecv += 1;
      chatCounts.set(m.chatId, (chatCounts.get(m.chatId) || 0) + 1);
    }
    bySession.push({ sessionId, name: session.name, sent: sSent, received: sRecv });
  }
  const topChats = [...chatCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([chatId, messageCount]) => ({ chatId, chatName: chatId.replace(/@.*/, ''), messageCount }));
  res.json({ timeSeries, byType, bySession, topChats });
});

// --- Infrastructure ---
api.get('/infra/status', (_req, res) => {
  res.json({
    database: { connected: true, type: savedConfig.database.type, host: 'in-memory', builtIn: false },
    redis: { enabled: false, connected: false, host: 'localhost', port: 6379, builtIn: false },
    queue: { enabled: false, webhooks: { pending: 0, completed: 0, failed: 0 } },
    storage: { type: savedConfig.storage.type, path: savedConfig.storage.localPath, builtIn: false },
    engine: { type: savedConfig.engine.type, headless: savedConfig.engine.headless },
    envPinned: [],
  });
});

api.get('/infra/storage/files/count', (_req, res) => {
  res.json({ storageType: savedConfig.storage.type, count: 0, sizeBytes: 0, sizeMB: '0.00' });
});

api.get('/infra/update-check', (_req, res) => {
  res.json({ current: PKG_VERSION, latest: PKG_VERSION, updateAvailable: false, releaseUrl: null });
});

api.get('/infra/config', (_req, res) => res.json(savedConfig));

api.put('/infra/config', (req, res) => {
  const body = req.body || {};
  savedConfig = {
    database: { ...savedConfig.database, ...(body.database || {}) },
    redis: { ...savedConfig.redis, ...(body.redis || {}) },
    queue: { ...savedConfig.queue, ...(body.queue || {}) },
    storage: { ...savedConfig.storage, ...(body.storage || {}) },
    engine: { ...savedConfig.engine, ...(body.engine || {}) },
  };
  res.json({ message: 'Configuration saved in memory.', saved: true, envPath: 'in-memory', profiles: [] });
});

api.post('/infra/restart', (_req, res) => {
  res.json({ message: 'Simulated restart complete.', restarting: false, profiles: [], profilesToRemove: [], estimatedTime: 1 });
});

api.get('/infra/engines', (_req, res) => {
  res.json([
    { id: 'baileys', name: 'Baileys', enabled: true, features: ['pairing-code', 'groups', 'channels', 'status'], library: { name: '@whiskeysockets/baileys', version: '7.3.1' } },
    { id: 'whatsapp-web.js', name: 'WhatsApp Web.js', enabled: false, features: ['qr', 'groups'] },
  ]);
});

api.get('/infra/engines/current', (_req, res) => {
  res.json({ engineType: savedConfig.engine.type });
});

api.get('/infra/export-data', (_req, res) => {
  const payload = {
    exportedAt: nowIso(),
    tables: {
      sessions: [...sessions.values()],
      webhooks: [...webhooksBySession.values()].flat(),
      templates: [...templatesBySession.values()].flat(),
      automationRules: [...automationBySession.values()].flat(),
    },
    omittedInlineMedia: 0,
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="openwa-backup.json"');
  res.send(JSON.stringify(payload, null, 2));
});

api.post('/infra/import-data', (_req, res) => {
  res.json({ imported: true, counts: {}, message: 'Import acknowledged in preview mode.' });
});

// --- Plugins & Integration Fabric ---
api.get('/plugins', (_req, res) => res.json(plugins));
api.get('/plugins/catalog', (_req, res) => res.json([]));
api.get('/plugins/:id', (req, res) => {
  const p = plugins.find(item => item.id === req.params.id);
  if (!p) return res.status(404).json({ message: 'Plugin not found' });
  res.json(p);
});
api.post('/plugins/:id/enable', (req, res) => {
  const p = plugins.find(item => item.id === req.params.id);
  if (!p) return res.status(404).json({ message: 'Plugin not found' });
  p.status = 'enabled';
  res.json({ success: true, message: 'Plugin enabled' });
});
api.post('/plugins/:id/disable', (req, res) => {
  const p = plugins.find(item => item.id === req.params.id);
  if (!p) return res.status(404).json({ message: 'Plugin not found' });
  p.status = 'disabled';
  res.json({ success: true, message: 'Plugin disabled' });
});
api.put('/plugins/:id/config', (req, res) => {
  const p = plugins.find(item => item.id === req.params.id);
  if (!p) return res.status(404).json({ message: 'Plugin not found' });
  p.config = { ...(req.body?.config || {}) };
  res.json({ success: true, message: 'Config updated' });
});
api.put('/plugins/:id/sessions', (req, res) => {
  const p = plugins.find(item => item.id === req.params.id);
  if (!p) return res.status(404).json({ message: 'Plugin not found' });
  p.activeSessions = Array.isArray(req.body?.sessions) ? req.body.sessions : ['*'];
  res.json(p);
});
api.put('/plugins/:id/config/:sid', (_req, res) => res.json({ success: true, message: 'Session config updated' }));
api.get('/plugins/:id/health', (_req, res) => res.json({ healthy: true }));
api.delete('/plugins/:id', (_req, res) => res.json({ success: true, message: 'Plugin removed' }));

api.get('/integration/plugins/:pluginId/instances', (req, res) => {
  res.json(pluginInstances.get(req.params.pluginId) || []);
});
api.post('/integration/plugins/:pluginId/instances', (req, res) => {
  const list = pluginInstances.get(req.params.pluginId) || [];
  const secret = req.body?.secret || crypto.randomBytes(16).toString('hex');
  const instance = {
    id: uuid(),
    pluginId: req.params.pluginId,
    instanceId: String(req.body?.instanceId || uuid().slice(0, 8)),
    sessionScope: req.body?.sessionScope ?? null,
    secret,
    verifyToken: req.body?.verifyToken ?? null,
    config: req.body?.config ?? null,
    enabled: true,
    createdAt: nowIso(),
    updatedAt: nowIso(),
    ingressUrls: [],
  };
  list.push(instance);
  pluginInstances.set(req.params.pluginId, list);
  res.status(201).json(instance);
});
api.patch('/integration/plugins/:pluginId/instances/:iid', (req, res) => {
  const list = pluginInstances.get(req.params.pluginId) || [];
  const inst = list.find(i => i.instanceId === req.params.iid);
  if (!inst) return res.status(404).json({ message: 'Instance not found' });
  if (typeof req.body?.enabled === 'boolean') inst.enabled = req.body.enabled;
  if (req.body && Object.hasOwn(req.body, 'sessionScope')) inst.sessionScope = req.body.sessionScope;
  if (req.body && Object.hasOwn(req.body, 'config')) inst.config = req.body.config;
  inst.updatedAt = nowIso();
  res.json({ ...inst, secret: '***' });
});
api.post('/integration/plugins/:pluginId/instances/:iid/regenerate-secret', (req, res) => {
  const list = pluginInstances.get(req.params.pluginId) || [];
  const inst = list.find(i => i.instanceId === req.params.iid);
  if (!inst) return res.status(404).json({ message: 'Instance not found' });
  inst.secret = crypto.randomBytes(16).toString('hex');
  res.json(inst);
});
api.delete('/integration/plugins/:pluginId/instances/:iid', (req, res) => {
  const list = pluginInstances.get(req.params.pluginId) || [];
  pluginInstances.set(req.params.pluginId, list.filter(i => i.instanceId !== req.params.iid));
  res.status(204).end();
});

app.use('/api', api);

// Serve built dashboard static files + SPA fallback (Express 5 safe).
app.use(express.static(DIST_DIR));
app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ message: `Route not found: ${req.method} ${req.path}` });
  }
  const indexHtml = path.join(DIST_DIR, 'index.html');
  if (!fs.existsSync(indexHtml)) {
    return res.status(503).send('Dashboard build missing. Run npm run build first.');
  }
  res.sendFile(indexHtml);
});

server.listen(PORT, HOST, () => {
  console.log(`OpenWA dashboard server listening on http://${HOST}:${PORT}`);
});
