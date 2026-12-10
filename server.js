'use strict';
// Serveur Among CFPT — étape 5 : parties (créer / rejoindre), host, imposteurs, rôles.
const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const AUTH_SECRET = process.env.AUTH_SECRET || '';
const MAX_ONLINE = 60;                     // connexions au total
const MAX_ROOMS = 30;                      // parties en même temps
const ROOM_MAX = 10;                       // joueurs par partie
const MIN_TO_START = 2;                    // 2 pour les tests (le cahier des charges prévoit 4)
const MAX_IMPOSTORS = 3;
const TICK_MS = 33;                        // ~30 envois par seconde
const MAX_MSG_PER_SEC = 40;
const { walkable, SPAWN } = require('./mask.js');   // zones marchables de la salle de classe
const MAPM = require('./mapmask.js');                 // zones marchables de la carte du CFPT (pendant la partie)
const MAX_JUMP = 120;                               // déplacement maximal accepté par message (anti-téléportation)
const COLORS = 10;                                  // nombre de couleurs (0 à 9), une couleur = un joueur de la partie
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

const online = new Map();   // pseudo en minuscules -> joueur { key, pseudo, ws, room, x, y, color, role, n, t0 }
const rooms = new Map();    // id -> { id, name, hostKey, players: Map(key -> joueur), impostors, state: 'lobby' | 'playing' }
let nextRoomId = 1;

const server = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('Among CFPT ok'); });
const wss = new WebSocketServer({ server, maxPayload: 2048 });

function send(ws, o) { if (ws.readyState === 1) ws.send(JSON.stringify(o)); }

function roomList() {
  return [...rooms.values()].map(r => ({
    id: r.id, name: r.name, host: r.players.get(r.hostKey).pseudo, count: r.players.size, max: ROOM_MAX, state: r.state
  }));
}

function cleanName(s, fallback) {
  const t = typeof s === 'string' ? s.replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, 24) : '';
  return t || fallback;
}

function spawnFor(index) {
  const x = SPAWN.x + [0, 36, -36, 72, -72][index % 5], y = SPAWN.y + Math.floor(index / 5) * 36;
  return walkable(x, y) ? { x, y } : { x: SPAWN.x, y: SPAWN.y };
}

const MAP_OFFSETS = [[0,0],[44,0],[-44,0],[0,40],[0,-40],[44,40],[-44,40],[44,-40],[-44,-40],[88,0],[-88,0]];
function mapSpawn(i) {
  for (let k = 0; k < MAP_OFFSETS.length; k++) {
    const o = MAP_OFFSETS[(i + k) % MAP_OFFSETS.length], x = MAPM.SPAWN.x + o[0], y = MAPM.SPAWN.y + o[1];
    if (MAPM.walkable(x, y)) return { x, y };
  }
  return { x: MAPM.SPAWN.x, y: MAPM.SPAWN.y };
}
const canWalk = (r, x, y) => (r.state === 'playing' ? MAPM.walkable(x, y) : walkable(x, y));

function joinRoom(p, r) {
  const s = spawnFor(r.players.size);
  p.room = r; p.x = s.x; p.y = s.y; p.color = null; p.role = null;
  r.players.set(p.key, p);
  send(p.ws, { t: 'joined', id: r.id, name: r.name, x: p.x, y: p.y });
}

function leaveRoom(p) {
  const r = p.room;
  if (!r) return;
  r.players.delete(p.key);
  p.room = null; p.role = null; p.color = null;
  if (!r.players.size) { rooms.delete(r.id); return; }
  if (r.hostKey === p.key) r.hostKey = r.players.keys().next().value;   // le suivant devient host
}

function startGame(r) {
  const keys = [...r.players.keys()];
  const n = Math.min(Math.max(1, r.impostors), keys.length - 1);   // toujours au moins 1 équipier
  const chosen = new Set();
  while (chosen.size < n) chosen.add(keys[crypto.randomInt(keys.length)]);
  const names = keys.filter(k => chosen.has(k)).map(k => r.players.get(k).pseudo);
  r.state = 'playing';
  let i = 0;
  for (const [k, p] of r.players) {
    const sp = mapSpawn(i++); p.x = sp.x; p.y = sp.y; send(p.ws, { t: 'pos', x: p.x, y: p.y });
    p.role = chosen.has(k) ? 'impostor' : 'crew';
    send(p.ws, { t: 'role', role: p.role, mates: p.role === 'impostor' ? names : [] });
  }
}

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
      const old = online.get(key);
      if (!old && online.size >= MAX_ONLINE) { send(ws, { t: 'full' }); ws.close(4003, 'full'); return; }
      clearTimeout(timer);
      if (old && old.ws !== ws) {
        send(old.ws, { t: 'replaced' }); try { old.ws.close(4002, 'replaced'); } catch (e) {}
        leaveRoom(old);
      }
      me = { key, pseudo: m.pseudo, ws, room: null, x: SPAWN.x, y: SPAWN.y, color: null, role: null, n: 0, t0: Date.now() };
      online.set(key, me);
      send(ws, { t: 'auth_ok', pseudo: me.pseudo });
      send(ws, { t: 'rooms', rooms: roomList() });
      return;
    }
    // anti-spam
    const now = Date.now();
    if (now - me.t0 > 1000) { me.t0 = now; me.n = 0; }
    if (++me.n > MAX_MSG_PER_SEC) return;

    const r = me.room;
    if (!r) {                                   // ----- menu : créer / rejoindre -----
      if (m.t === 'list') send(ws, { t: 'rooms', rooms: roomList() });
      else if (m.t === 'create') {
        if (rooms.size >= MAX_ROOMS) { send(ws, { t: 'join_fail', error: 'toomany' }); return; }
        const room = { id: nextRoomId++, name: cleanName(m.name, 'Partie de ' + me.pseudo), hostKey: me.key, players: new Map(), impostors: 1, state: 'lobby' };
        rooms.set(room.id, room);
        joinRoom(me, room);
      } else if (m.t === 'join') {
        const room = rooms.get(m.id);
        if (!room) { send(ws, { t: 'join_fail', error: 'gone' }); return; }
        if (room.state !== 'lobby') { send(ws, { t: 'join_fail', error: 'started' }); return; }
        if (room.players.size >= ROOM_MAX) { send(ws, { t: 'join_fail', error: 'full' }); return; }
        joinRoom(me, room);
      }
      return;
    }
    // ----- dans une partie -----
    if (m.t === 'move' && Number.isFinite(m.x) && Number.isFinite(m.y)) {
      // refus si la case n'est pas marchable ou si le saut est trop grand
      if (canWalk(r, m.x, m.y) && Math.hypot(m.x - me.x, m.y - me.y) <= MAX_JUMP) { me.x = m.x; me.y = m.y; }
    } else if (m.t === 'color' && Number.isInteger(m.c) && m.c >= 0 && m.c < COLORS) {
      // choix de couleur : près de l'ordinateur, couleur libre dans cette partie
      if (Math.hypot(me.x - COMPUTER.x, me.y - COMPUTER.y) > COMPUTER_REACH) { send(ws, { t: 'color_fail', error: 'far' }); return; }
      for (const p of r.players.values()) if (p !== me && p.color === m.c) { send(ws, { t: 'color_fail', error: 'taken' }); return; }
      me.color = m.c;
      send(ws, { t: 'color_ok', c: m.c });
    } else if (m.t === 'impostors' && r.hostKey === me.key && r.state === 'lobby' && Number.isInteger(m.n) && m.n >= 1 && m.n <= MAX_IMPOSTORS) {
      r.impostors = m.n;
    } else if (m.t === 'start' && r.hostKey === me.key && r.state === 'lobby') {
      if (r.players.size < MIN_TO_START) { send(ws, { t: 'start_fail', error: 'few', min: MIN_TO_START }); return; }
      startGame(r);
    } else if (m.t === 'end' && r.hostKey === me.key && r.state === 'playing') {
      r.state = 'lobby';
      let i = 0;
      for (const p of r.players.values()) {
        const sp = spawnFor(i++); p.x = sp.x; p.y = sp.y; send(p.ws, { t: 'pos', x: p.x, y: p.y });
        p.role = null; send(p.ws, { t: 'role', role: null, mates: [] });
      }
    } else if (m.t === 'leave') {
      leaveRoom(me);
      send(ws, { t: 'left' });
      send(ws, { t: 'rooms', rooms: roomList() });
    }
  });
  ws.on('close', () => {
    clearTimeout(timer);
    if (me && online.get(me.key) === me) { leaveRoom(me); online.delete(me.key); }
  });
  ws.on('error', () => {});
});

let tick = 0;
setInterval(() => {
  tick++;
  for (const r of rooms.values()) {
    const host = r.players.get(r.hostKey).pseudo;
    const list = [...r.players.values()].map(p => ({ p: p.pseudo, x: Math.round(p.x), y: Math.round(p.y), c: p.color }));
    const msg = JSON.stringify({ t: 'state', host, phase: r.state, impostors: r.impostors, players: list });
    for (const p of r.players.values()) if (p.ws.readyState === 1) p.ws.send(msg);
  }
  if (tick % 30 === 0) {                                 // environ 1 fois par seconde : liste des parties pour ceux qui sont au menu
    const msg = JSON.stringify({ t: 'rooms', rooms: roomList() });
    for (const p of online.values()) if (!p.room && p.ws.readyState === 1) p.ws.send(msg);
  }
}, TICK_MS);

if (require.main === module) {
  server.listen(PORT, () => console.log(`Among CFPT : port ${PORT}, secret ${AUTH_SECRET ? 'ok' : 'MANQUANT'}`));
}
module.exports = { server, verifyToken };
