'use strict';
// Serveur Among CFPT — étape 3 : lobby multijoueur (positions en direct).
const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const AUTH_SECRET = process.env.AUTH_SECRET || '';
const MAX_PLAYERS = 10;
const TICK_MS = 33;                        // ~30 envois par seconde
const MAX_MSG_PER_SEC = 40;
const { walkable, SPAWN } = require('./mask.js');   // zones marchables de la salle de classe
const MAX_JUMP = 120;                               // déplacement maximal accepté par message (anti-téléportation)
const COLORS = 10;                                  // nombre de couleurs (0 à 9), une couleur = un joueur
const COMPUTER = { x: 850, y: 150 };                // ordinateur de la salle (choix de la couleur)
const COMPUTER_REACH = 130;                         // distance maximale pour l'utiliser

// Jeton du compte Sovereign : "expiration.signature" (HMAC-SHA256 de "pseudo|expiration")
function verifyToken(pseudo, token) {
  if (!AUTH_SECRET || typeof token !== 'string' || typeof pseudo !== 'string') return false;
  const m = /^(\d{1,12})\.([0-9a-f]{64})$/.exec(token);
  if (!m) return false;
  if (parseInt(m[1], 10) < Math.floor(Date.now() / 1000)) return false;
  const want = crypto.createHmac('sha256', AUTH_SECRET).update(`${pseudo}|${m[1]}`).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(want), Buffer.from(m[2]));
}

const players = new Map();   // pseudo en minuscules -> { pseudo, ws, x, y, n, t0 }

const server = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('Among CFPT ok'); });
const wss = new WebSocketServer({ server, maxPayload: 2048 });

function send(ws, o) { if (ws.readyState === 1) ws.send(JSON.stringify(o)); }

wss.on('connection', (ws) => {
  let me = null;
  const timer = setTimeout(() => { if (!me) ws.close(4001, 'auth timeout'); }, 10000);
  ws.on('message', (raw) => {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    if (!me) {
      if (m.t !== 'auth') return;
      if (!verifyToken(m.pseudo, m.token)) { send(ws, { t: 'auth_fail', error: 'Session expirée. Reconnecte-toi.' }); return; }
      const key = m.pseudo.toLowerCase();
      const old = players.get(key);
      if (!old && players.size >= MAX_PLAYERS) { send(ws, { t: 'full' }); ws.close(4003, 'full'); return; }
      clearTimeout(timer);
      if (old && old.ws !== ws) { send(old.ws, { t: 'replaced' }); try { old.ws.close(4002, 'replaced'); } catch (e) {} }
      me = { key, pseudo: m.pseudo, ws, x: old ? old.x : SPAWN.x, y: old ? old.y : SPAWN.y, color: old ? old.color : null, n: 0, t0: Date.now() };
      players.set(key, me);
      send(ws, { t: 'auth_ok', pseudo: me.pseudo, x: me.x, y: me.y, color: me.color });
      return;
    }
    // anti-spam
    const now = Date.now();
    if (now - me.t0 > 1000) { me.t0 = now; me.n = 0; }
    if (++me.n > MAX_MSG_PER_SEC) return;
    if (m.t === 'move' && Number.isFinite(m.x) && Number.isFinite(m.y)) {
      // refus si la case n'est pas marchable ou si le saut est trop grand
      if (walkable(m.x, m.y) && Math.hypot(m.x - me.x, m.y - me.y) <= MAX_JUMP) { me.x = m.x; me.y = m.y; }
    } else if (m.t === 'color' && Number.isInteger(m.c) && m.c >= 0 && m.c < COLORS) {
      // choix de couleur : il faut être près de l'ordinateur, et la couleur doit être libre
      if (Math.hypot(me.x - COMPUTER.x, me.y - COMPUTER.y) > COMPUTER_REACH) { send(ws, { t: 'color_fail', error: 'far' }); return; }
      for (const p of players.values()) if (p !== me && p.color === m.c) { send(ws, { t: 'color_fail', error: 'taken' }); return; }
      me.color = m.c;
      send(ws, { t: 'color_ok', c: m.c });
    }
  });
  ws.on('close', () => {
    clearTimeout(timer);
    if (me && players.get(me.key) === me) players.delete(me.key);
  });
  ws.on('error', () => {});
});

setInterval(() => {
  if (!players.size) return;
  const list = [...players.values()].map(p => ({ p: p.pseudo, x: Math.round(p.x), y: Math.round(p.y), c: p.color }));
  const msg = JSON.stringify({ t: 'state', players: list });
  for (const p of players.values()) if (p.ws.readyState === 1) p.ws.send(msg);
}, TICK_MS);

if (require.main === module) {
  server.listen(PORT, () => console.log(`Among CFPT : port ${PORT}, secret ${AUTH_SECRET ? 'ok' : 'MANQUANT'}`));
}
module.exports = { server, verifyToken };
