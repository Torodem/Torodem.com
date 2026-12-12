// torodem chat: IRC-style chat on Cloudflare Workers + one Durable Object.
// Secret:  INVITE_CODE      (wrangler secret put INVITE_CODE, min 8 chars)
// Var:     ALLOWED_ORIGINS  (wrangler.jsonc, e.g. https://torodem.com)
import { DurableObject } from 'cloudflare:workers';

const USER_RE = /^[a-z0-9_]{3,16}$/;
const CHAN_RE = /^#[a-z0-9_-]{1,24}$/;
const MAX_TEXT = 400;
const MAX_CHANS_PER_USER = 10;
const MAX_CHANS_TOTAL = 50;
const HISTORY = 50;
const LOBBY = '#lobby';
const FAIL_LIMIT = 5;
const FAIL_WINDOW = 10 * 60 * 1000;

const enc = new TextEncoder();
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));

// PBKDF2-SHA512 at 100k iterations, the most Workers allows
async function derive(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt, iterations: 100000 }, key, 512));
}
async function safeEqual(a, b) {
  const ha = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(a)));
  const hb = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(b)));
  return crypto.subtle.timingSafeEqual(ha, hb);
}

export default {
  async fetch(req, env) {
    if (!env.INVITE_CODE || env.INVITE_CODE.length < 8) throw new Error('INVITE_CODE secret required (min 8 chars)');
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    if (!allowed.length) throw new Error('ALLOWED_ORIGINS var required');

    const url = new URL(req.url);
    if (url.pathname === '/health') return new Response('ok');
    if (url.pathname !== '/ws') return new Response('not found', { status: 404 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
    if (!allowed.includes(req.headers.get('Origin'))) return new Response('forbidden', { status: 403 });

    return env.HUB.get(env.HUB.idFromName('main')).fetch(req);
  },
};

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.clients = new Map();                                  // username -> session
    this.channels = new Map([[LOBBY, { members: new Set(), history: [] }]]);
    this.fails = new Map();                                    // ip -> { count, reset }
    this.registering = new Set();                              // usernames being created right now
  }

  fetch(req) {
    const pair = new WebSocketPair();
    const [client, ws] = Object.values(pair);
    ws.accept();
    const s = { ws, ip: req.headers.get('CF-Connecting-IP') || 'unknown', user: null, chans: new Set(), sent: [], authing: false };
    const timer = setTimeout(() => { if (!s.user) ws.close(1000, 'auth timeout'); }, 15000);

    ws.addEventListener('message', async ev => {
      if (typeof ev.data !== 'string' || ev.data.length > 4096) return;
      let m;
      try { m = JSON.parse(ev.data); } catch { return; }
      if (!m || typeof m.t !== 'string') return;

      if (!s.user) {
        if (m.t !== 'auth' || s.authing) return;
        s.authing = true;
        try { await this.authenticate(s, m); } catch (e) { console.error('auth:', e.message); ws.close(1011, 'error'); }
        s.authing = false;
        return;
      }
      this.handle(s, m);
    });
    const done = () => { clearTimeout(timer); this.cleanup(s); };
    ws.addEventListener('close', done);
    ws.addEventListener('error', done);

    return new Response(null, { status: 101, webSocket: client });
  }

  // ── helpers ──
  send(s, obj) { if (s.ws.readyState === 1) s.ws.send(JSON.stringify(obj)); }
  toChan(chan, obj, except) {
    const c = this.channels.get(chan);
    if (c) for (const m of c.members) if (m !== except) this.send(m, obj);
  }
  names(chan) { return [...this.channels.get(chan).members].map(m => m.user).sort(); }

  blocked(ip) {
    const f = this.fails.get(ip);
    if (!f) return false;
    if (Date.now() > f.reset) { this.fails.delete(ip); return false; }
    return f.count >= FAIL_LIMIT;
  }
  recordFail(ip) {
    const f = this.fails.get(ip);
    if (!f || Date.now() > f.reset) this.fails.set(ip, { count: 1, reset: Date.now() + FAIL_WINDOW });
    else f.count++;
  }

  join(s, chan) {
    if (!CHAN_RE.test(chan)) return this.send(s, { t: 'err', text: 'channel names look like #name (letters, numbers, - _)' });
    if (s.chans.has(chan)) return;
    if (s.chans.size >= MAX_CHANS_PER_USER) return this.send(s, { t: 'err', text: 'you are in too many channels' });
    if (!this.channels.has(chan)) {
      if (this.channels.size >= MAX_CHANS_TOTAL) return this.send(s, { t: 'err', text: 'server has too many channels' });
      this.channels.set(chan, { members: new Set(), history: [] });
    }
    const c = this.channels.get(chan);
    c.members.add(s);
    s.chans.add(chan);
    this.toChan(chan, { t: 'join', chan, nick: s.user }, s);
    this.send(s, { t: 'joined', chan, users: this.names(chan), history: c.history });
  }

  leave(s, chan) {
    const c = this.channels.get(chan);
    c.members.delete(s);
    s.chans.delete(chan);
    if (c.members.size === 0 && chan !== LOBBY) this.channels.delete(chan);
    else this.toChan(chan, { t: 'part', chan, nick: s.user });
  }

  cleanup(s) {
    for (const chan of [...s.chans]) this.leave(s, chan);
    if (s.user && this.clients.get(s.user) === s) this.clients.delete(s.user);
  }

  allowed(s) { // 6 messages per 8 seconds
    const now = Date.now();
    s.sent = s.sent.filter(t => now - t < 8000);
    if (s.sent.length >= 6) return false;
    s.sent.push(now);
    return true;
  }

  async authenticate(s, m) {
    const fail = error => this.send(s, { t: 'authfail', error });
    if (this.blocked(s.ip)) { fail('too many failed attempts, try again later'); return s.ws.close(1008, 'blocked'); }
    const user = typeof m.user === 'string' ? m.user.trim().toLowerCase() : '';
    const pass = typeof m.pass === 'string' ? m.pass : '';
    if (!USER_RE.test(user)) return fail('username: 3-16 chars, a-z 0-9 _');
    if (pass.length < 10 || pass.length > 128) return fail('password must be 10-128 characters');

    if (m.register === true) {
      if (typeof m.invite !== 'string' || !(await safeEqual(m.invite, this.env.INVITE_CODE))) {
        this.recordFail(s.ip); return fail('invalid invite code');
      }
      if (this.registering.has(user) || await this.ctx.storage.get('acct:' + user)) return fail('username taken');
      this.registering.add(user);
      try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await derive(pass, salt);
        await this.ctx.storage.put('acct:' + user, { salt: hex(salt), hash: hex(hash), created: new Date().toISOString() });
      } finally { this.registering.delete(user); }
    } else {
      const acc = await this.ctx.storage.get('acct:' + user);
      // same work and same message whether the user exists or not
      const salt = acc ? unhex(acc.salt) : crypto.getRandomValues(new Uint8Array(16));
      const hash = await derive(pass, salt);
      if (!acc || !crypto.subtle.timingSafeEqual(hash, unhex(acc.hash))) {
        this.recordFail(s.ip); return fail('wrong username or password');
      }
    }

    const old = this.clients.get(user);
    if (old) { this.send(old, { t: 'err', text: 'logged in from another place' }); old.ws.close(1000, 'replaced'); this.cleanup(old); }
    s.user = user;
    this.clients.set(user, s);
    this.send(s, { t: 'authok', nick: user });
    this.join(s, LOBBY);
  }

  handle(s, m) {
    const chan = typeof m.chan === 'string' ? m.chan.toLowerCase() : '';
    switch (m.t) {
      case 'join': return this.join(s, chan);
      case 'part':
        if (!s.chans.has(chan)) return this.send(s, { t: 'err', text: 'you are not in ' + chan });
        this.leave(s, chan);
        return this.send(s, { t: 'parted', chan });
      case 'list': return this.send(s, { t: 'list', chans: [...this.channels].map(([c, v]) => ({ chan: c, count: v.members.size })) });
      case 'who':
        if (!s.chans.has(chan)) return this.send(s, { t: 'err', text: 'you are not in ' + chan });
        return this.send(s, { t: 'users', chan, users: this.names(chan) });
      case 'msg':
      case 'me': {
        if (!s.chans.has(chan)) return this.send(s, { t: 'err', text: 'you are not in ' + chan });
        const text = clean(m.text);
        if (!text) return;
        if (!this.allowed(s)) return this.send(s, { t: 'err', text: 'slow down' });
        const rec = { t: 'msg', chan, from: s.user, text, action: m.t === 'me', ts: Date.now() };
        const c = this.channels.get(chan);
        c.history.push(rec);
        if (c.history.length > HISTORY) c.history.shift();
        return this.toChan(chan, rec);
      }
      case 'pm': {
        const to = typeof m.to === 'string' ? m.to.toLowerCase() : '';
        const target = this.clients.get(to);
        const text = clean(m.text);
        if (!text) return;
        if (!target) return this.send(s, { t: 'err', text: to + ' is not online' });
        if (!this.allowed(s)) return this.send(s, { t: 'err', text: 'slow down' });
        const rec = { t: 'pm', from: s.user, to, text, action: false, ts: Date.now() };
        this.send(target, rec);
        if (target !== s) this.send(s, rec);
      }
    }
  }
}

function clean(text) {
  return String(text).replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_TEXT);
}
