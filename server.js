'use strict';

const crypto = require('crypto');
const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = Number(process.env.PORT) || 3000;
const FARM_KEY = (process.env.AGRODESK_FARM_KEY || '').trim();

function timingSafeEquals(a, b) {
  const hA = crypto.createHash('sha256').update(String(a || ''), 'utf8').digest();
  const hB = crypto.createHash('sha256').update(String(b || ''), 'utf8').digest();
  return crypto.timingSafeEqual(hA, hB);
}

function checkFarmKey(candidate) {
  if (!FARM_KEY) return true;
  if (!candidate) return false;
  return timingSafeEquals(String(candidate).trim(), FARM_KEY);
}

function extractKeyFromReq(req) {
  const auth = req.headers.authorization || '';
  if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  const custom = req.headers['x-farm-key'];
  return typeof custom === 'string' ? custom.trim() : '';
}

function sanitizeId(raw) {
  return String(raw || '').replace(/\D/g, '').slice(0, 9);
}

function sanitizeIp(raw) {
  return String(raw || '').trim().replace(/[^0-9a-fA-F.:]/g, '').slice(0, 45);
}

function sanitizeText(raw, maxLen) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\r\n\t]+/g, ' ').trim().slice(0, maxLen);
}

function normalizeMac(raw) {
  return String(raw || '').replace(/[^a-fA-F0-9]/g, '').toUpperCase();
}

function formatMac(raw) {
  const hex = normalizeMac(raw).slice(0, 12);
  const parts = hex.match(/.{1,2}/g);
  return parts ? parts.join(':') : '';
}

const relayHosts = new Map();
const relaySocketToHostId = new Map();
const relaySessions = new Map();
const notebooks = [];

function getHostListPayload() {
  return Array.from(relayHosts.values()).map((h) => ({
    id: h.id,
    name: h.name,
    hostname: h.hostname,
    localIp: h.localIp,
    mac: h.mac,
    role: h.role,
  }));
}

function broadcastRelayHosts() {
  const payload = JSON.stringify({ type: 'relay:hosts', hosts: getHostListPayload() });
  for (const h of relayHosts.values()) {
    if (h.ws.readyState === WebSocket.OPEN) {
      try { h.ws.send(payload); } catch {}
    }
  }
}

function findRelayHost(targetId, localIp) {
  const cleanId = sanitizeId(targetId);
  if (cleanId.length >= 6 && relayHosts.has(cleanId)) {
    return relayHosts.get(cleanId);
  }
  const cleanTargetIp = sanitizeIp(localIp);
  if (cleanTargetIp) {
    const bare = cleanTargetIp.split(':')[0];
    for (const h of relayHosts.values()) {
      if (h.localIp && (h.localIp === cleanTargetIp || h.localIp.split(':')[0] === bare)) {
        return h;
      }
    }
  }
  return undefined;
}

function cleanupRelaySession(sessionId) {
  const sess = relaySessions.get(sessionId);
  if (!sess) return;
  relaySessions.delete(sessionId);
  if (sess.timeoutTimer) {
    clearTimeout(sess.timeoutTimer);
    sess.timeoutTimer = null;
  }
  try { if (sess.viewerWs.readyState === WebSocket.OPEN) sess.viewerWs.close(); } catch {}
  try { if (sess.hostWs && sess.hostWs.readyState === WebSocket.OPEN) sess.hostWs.close(); } catch {}
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Farm-Key',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req, callback) {
  let raw = '';
  req.on('data', (chunk) => {
    raw += chunk;
    if (raw.length > 131072) req.destroy();
  });
  req.on('end', () => {
    try { callback(null, raw ? JSON.parse(raw) : {}); }
    catch (err) { callback(err, null); }
  });
}

const server = http.createServer((req, res) => {
  const urlPath = (req.url || '/').split('?')[0];

  if (req.method === 'OPTIONS') {
    sendJson(res, 204, {});
    return;
  }

  if (urlPath === '/api/health' || urlPath === '/api/relay/status') {
    sendJson(res, 200, {
      ok: true,
      relayReady: true,
      relayOnlineCount: relayHosts.size,
      farmProtected: Boolean(FARM_KEY),
    });
    return;
  }

  if (urlPath === '/api/notebooks' && req.method === 'GET') {
    if (!checkFarmKey(extractKeyFromReq(req))) {
      sendJson(res, 401, { error: 'Chave da Fazenda invalida.' });
      return;
    }
    sendJson(res, 200, { notebooks: notebooks.slice().sort((a, b) => b.lastSeenAt - a.lastSeenAt) });
    return;
  }

  if (urlPath === '/api/notebooks/checkin' && req.method === 'POST') {
    if (!checkFarmKey(extractKeyFromReq(req))) {
      sendJson(res, 401, { error: 'Chave da Fazenda invalida.' });
      return;
    }
    readJsonBody(req, (err, body) => {
      if (err || !body) {
        sendJson(res, 400, { error: 'JSON invalido.' });
        return;
      }
      const hostname = sanitizeText(body.hostname, 64);
      const collaboratorName = sanitizeText(body.collaboratorName, 64) || hostname || 'Colaborador';
      const sector = sanitizeText(body.sector, 48) || 'Fazenda';
      const localIp = sanitizeIp(body.localIp || '');
      const macAddress = formatMac(body.macAddress || '');
      const rustdeskId = String(body.rustdeskId || '').replace(/\D/g, '').slice(0, 12);
      const now = Date.now();
      const idx = notebooks.findIndex(
        (n) =>
          (macAddress && normalizeMac(n.macAddress) === normalizeMac(macAddress)) ||
          (rustdeskId.length >= 6 && n.rustdeskId === rustdeskId) ||
          (hostname && n.hostname.toLowerCase() === hostname.toLowerCase()),
      );
      const rec = {
        id: idx >= 0 ? notebooks[idx].id : crypto.randomUUID(),
        hostname: hostname || collaboratorName,
        collaboratorName,
        sector,
        localIp,
        macAddress,
        rustdeskId,
        lastSeenAt: now,
        source: body.source === 'auto-checkin' ? 'auto-checkin' : 'manual',
      };
      if (idx >= 0) notebooks[idx] = rec;
      else notebooks.unshift(rec);
      sendJson(res, 200, { ok: true, notebook: rec });
    });
    return;
  }

  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(
    '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>AgroDesk Nuvem Relay</title>' +
      '<style>body{margin:0;background:#0b121e;color:#e2e8f0;font-family:Segoe UI,Arial,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh}' +
      '.card{background:#131d2e;border:1px solid #23324d;border-radius:14px;padding:28px 32px;max-width:460px}' +
      'h1{margin:0 0 8px;font-size:20px;color:#34d399}p{margin:8px 0;font-size:14px;line-height:1.5;color:#cbd5e1}' +
      'code{background:#0b121e;padding:2px 6px;border-radius:5px;color:#7dd3fc}</style></head><body><div class="card">' +
      '<h1>AgroDesk Nuvem Relay Online</h1>' +
      '<p>Ponte WebSocket (<code>/relay-ws</code>) ativa para conexoes fora da rede sem VPN.</p>' +
      '<p>PCs conectados agora: <strong>' + relayHosts.size + '</strong></p>' +
      '<p>Protecao por Chave da Fazenda: <strong>' + (FARM_KEY ? 'Ativa' : 'Aberta (opcional)') + '</strong></p>' +
      '<p>Copie a URL desta pagina (<code>https://...</code>) e cole em <strong>Config. Nuvem</strong> no AgroDesk.</p>' +
      '</div></body></html>',
  );
});

const relayWss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

server.on('upgrade', (request, socket, head) => {
  const pathname = (request.url || '/').split('?')[0];
  if (pathname === '/relay-ws') {
    relayWss.handleUpgrade(request, socket, head, (ws) => {
      relayWss.emit('connection', ws, request);
    });
  } else {
    socket.destroy();
  }
});

relayWss.on('connection', (ws) => {
  let boundSessionId = null;
  let boundRole = null;
  const keepalive = setInterval(() => {
    if (ws.readyState === WebSocket.OPEN) {
      try { ws.ping(); } catch {}
    }
  }, 25000);

  ws.on('message', (data, isBinary) => {
    if (isBinary) {
      if (!boundSessionId) return;
      const sess = relaySessions.get(boundSessionId);
      if (!sess || !sess.paired) return;
      const peer = boundRole === 'viewer' ? sess.hostWs : sess.viewerWs;
      if (peer && peer.readyState === WebSocket.OPEN) {
        peer.send(data, { binary: true });
      }
      return;
    }

    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    const mType = typeof msg.type === 'string' ? msg.type : '';

    if (mType === 'relay:ping') {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'relay:pong' }));
      return;
    }

    if (mType === 'relay:register') {
      if (!checkFarmKey(msg.farmKey)) {
        ws.send(JSON.stringify({ type: 'relay:error', reason: 'Chave Master invalida para Nuvem Relay.' }));
        ws.close();
        return;
      }
      const id = sanitizeId(msg.id);
      if (id.length < 6) {
        ws.send(JSON.stringify({ type: 'relay:error', reason: 'ID invalido.' }));
        return;
      }
      const prevId = relaySocketToHostId.get(ws);
      if (prevId && prevId !== id) relayHosts.delete(prevId);

      relayHosts.set(id, {
        id,
        name: sanitizeText(msg.name, 64) || 'PC',
        hostname: sanitizeText(msg.hostname, 64) || 'PC',
        localIp: sanitizeIp(msg.localIp || ''),
        mac: formatMac(msg.mac || ''),
        role: typeof msg.role === 'string' ? msg.role : 'collaborator',
        connectedAt: Date.now(),
        ws,
      });
      relaySocketToHostId.set(ws, id);
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'relay:registered', id }));
      }
      broadcastRelayHosts();
      return;
    }

    if (mType === 'relay:dial') {
      if (!checkFarmKey(msg.farmKey)) {
        ws.send(JSON.stringify({ type: 'relay:error', reason: 'Chave Master invalida para conectar via Nuvem.' }));
        ws.close();
        return;
      }
      const host = findRelayHost(msg.targetId || '', msg.localIp || '');
      if (!host || host.ws.readyState !== WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'relay:error', reason: 'Computador destino nao esta conectado na Nuvem Relay agora.' }));
        ws.close();
        return;
      }
      const sessionId = crypto.randomUUID();
      boundSessionId = sessionId;
      boundRole = 'viewer';
      const timeoutTimer = setTimeout(() => {
        const s = relaySessions.get(sessionId);
        if (s && !s.paired) {
          if (s.viewerWs.readyState === WebSocket.OPEN) {
            s.viewerWs.send(JSON.stringify({ type: 'relay:error', reason: 'Tempo esgotado aguardando resposta do PC remoto na Nuvem.' }));
          }
          cleanupRelaySession(sessionId);
        }
      }, 15000);

      relaySessions.set(sessionId, { id: sessionId, viewerWs: ws, hostWs: null, paired: false, timeoutTimer });
      host.ws.send(JSON.stringify({ type: 'relay:incoming', sessionId }));
      return;
    }

    if (mType === 'relay:accept') {
      const sessionId = typeof msg.sessionId === 'string' ? msg.sessionId.trim() : '';
      const sess = relaySessions.get(sessionId);
      if (!sess || sess.paired || sess.viewerWs.readyState !== WebSocket.OPEN) {
        ws.close();
        return;
      }
      sess.hostWs = ws;
      sess.paired = true;
      if (sess.timeoutTimer) {
        clearTimeout(sess.timeoutTimer);
        sess.timeoutTimer = null;
      }
      boundSessionId = sessionId;
      boundRole = 'host';
      const readyPayload = JSON.stringify({ type: 'relay:ready', sessionId });
      sess.hostWs.send(readyPayload);
      sess.viewerWs.send(readyPayload);
    }
  });

  ws.on('close', () => {
    clearInterval(keepalive);
    const hostId = relaySocketToHostId.get(ws);
    if (hostId) {
      relaySocketToHostId.delete(ws);
      const cur = relayHosts.get(hostId);
      if (cur && cur.ws === ws) {
        relayHosts.delete(hostId);
        broadcastRelayHosts();
      }
    }
    if (boundSessionId) cleanupRelaySession(boundSessionId);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('AgroDesk Nuvem Relay rodando na porta ' + PORT);
});
