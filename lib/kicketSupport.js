'use strict';

// Kicket support (Jud, 2026-12-31).
//
// Kicket organizers (people selling tickets on kicket.app) write from Help &
// chat in their organizer dashboard. Their messages land here, on the Kicket
// page, never in the Kronara Inbox or Live chat: Kicket keeps its own database
// (KICKET_DATABASE_URL), its own Online / Away / Offline switch, and its own
// phone alert. A conversation is one thing: live while someone is Online and
// the organizer is on the page, and an inbox ticket the rest of the time.
//
// The Kicket back end (a Kronara copy, lib/kicketSupport.js there) calls the
// /api/hooks/kicket* routes with KICKET_SUPPORT_KEY. The organizer's page asks
// it every few seconds while open, so replies need no callback. Replies an
// organizer hasn't seen within a few minutes are emailed to them.
//
// Later the same day:
// - Who you're talking with: the back end sends the organizer's business,
//   phone, public page, events and sales; the chat shows them in a card.
// - Visitors: the chat on kicket.app (not signed in) asks for a name, email and
//   phone first, then works the same way. The kicket.app worker relays with the
//   same key; the visitor's browser keeps a random token for its one
//   conversation (only its hash is kept here).
// - Names and photos: My profile on the Kronara dashboard sets the name and
//   photo Kicket people see (agent_profiles, lib/agentProfiles.js). Photos are
//   served at /kicket/agent-photo/<id>, an id made from the email, never the
//   email itself.

const crypto = require('crypto');
const { Pool } = require('pg');
const agentProfiles = require('./agentProfiles');
const closeEmail = require('./closeEmail');

const PRESENCE_SEC = 120;   // the page checks in every 30s
const LIVE_MIN = 10;        // an organizer who asked within this long is "on the page"
const EMAIL_AFTER_SEC = 180; // an unseen reply is emailed after this long
const WAIT_NOTE_MIN = 5;      // nobody answered this long: tell them they'll be emailed (Jud 2026-12-31)
const IDLE_MIN = 10;          // the Kicket page untouched or hidden this long: shown as away to customers
const REOPEN_DAYS = 7;      // a new message within this long joins their last conversation
const STATUSES = ['online', 'away', 'offline'];
const TABS = ['live', 'open', 'closed'];
const VISITOR_HOST = 'kicket.app';

const cap = (v, n) => String(v == null ? '' : v).replace(/\r\n/g, '\n').trim().slice(0, n);
const line = (v, n) => String(v == null ? '' : v).replace(/\s+/g, ' ').trim().slice(0, n);
const cleanStatus = (s) => { const v = String(s || '').toLowerCase(); return STATUSES.includes(v) ? v : null; };
const cleanTab = (s) => (TABS.includes(String(s)) ? String(s) : 'live');
const isEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const httpsUrl = (u, n) => { const s = line(u, n || 300); return /^https:\/\/[^\s"'<>]+$/i.test(s) ? s : ''; };
const int = (v) => { const n = parseInt(v, 10); return Number.isFinite(n) && n >= 0 ? n : null; };
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
// A short, stable id for a person's photo address (same as the dashboard's), so emails aren't in URLs.
const photoId = (email) => sha(String(email || '').trim().toLowerCase()).slice(0, 16);

// Pure. Is this presence row someone who can take a Kicket chat right now?
function isOnline(row, now) {
  if (!row || row.status !== 'online' || !row.last_seen) return false;
  return now - new Date(row.last_seen).getTime() <= PRESENCE_SEC * 1000;
}
// Pure. May this support person use the Kicket page? Pages as the dashboard
// reported them; null means everything (admins, and anyone signed in here directly).
function canUseKicket(dashboardPages) {
  if (dashboardPages === null || dashboardPages === undefined) return true;
  return String(dashboardPages).split(',').map(s => s.trim()).includes('kicket');
}
// Pure. The organizer a hook is about, cleaned; null if it can't be trusted.
function cleanOrganizer(o) {
  const x = o || {};
  const id = parseInt(x.id, 10);
  const email = cap(x.email, 200).toLowerCase();
  if (!(id > 0) || !isEmail(email)) return null;
  return { id, email, name: cap(x.name, 120) || email.split('@')[0] };
}
// Pure. What the Kicket back end tells us about the organizer, for the card
// beside the chat. Anything that doesn't look right is left out.
function cleanProfile(p) {
  const x = p || {};
  const out = {};
  const str = { business: 120, phone: 30, instagram: 40, joined: 30, lastLogin: 30 };
  for (const k of Object.keys(str)) { const v = line(x[k], str[k]); if (v) out[k] = v; }
  if (out.phone && !/^[0-9+().\-\s]{5,30}$/.test(out.phone)) delete out.phone;
  if (out.instagram) out.instagram = out.instagram.replace(/^@/, '');
  if (out.instagram && !/^[A-Za-z0-9._]{1,30}$/.test(out.instagram)) delete out.instagram;
  for (const k of ['site', 'page', 'website']) { const v = httpsUrl(x[k]); if (v) out[k] = v; }
  for (const k of ['events', 'upcoming', 'ticketsSold', 'grossCents']) { const v = int(x[k]); if (v !== null) out[k] = v; }
  if (Array.isArray(x.nextEvents)) {
    out.nextEvents = x.nextEvents.slice(0, 3).map(e => ({ title: line(e && e.title, 100), when: line(e && e.when, 40), sold: int(e && e.sold) }))
      .filter(e => e.title);
  }
  return out;
}
// Pure. A website visitor's details: name, email and phone are all needed.
function cleanVisitor(v) {
  const x = v || {};
  const name = line(x.name, 80), email = line(x.email, 200).toLowerCase(), phone = line(x.phone, 30);
  if (!name) return { ok: false, reason: 'Add your name.' };
  if (!isEmail(email)) return { ok: false, reason: 'That email doesn\'t look right.' };
  if (!/^[0-9+().\-\s]{7,30}$/.test(phone) || phone.replace(/\D/g, '').length < 7) return { ok: false, reason: 'Add a phone number we can reach you at.' };
  return { ok: true, name, email, phone };
}
// Pure. The name a support person goes by. side 'kicket': the Kicket name set
// on the dashboard, else the Kronara support one, else their name in chats,
// profile name, account name, or the part of their email before the @.
function pickName(admin, prof, side) {
  const a = admin || {}, p = prof || {};
  const t = (s) => String(s || '').trim();
  const local = t(a.email).split('@')[0];
  if (side === 'kicket') return t(p.kicket_name) || t(p.support_name) || t(a.chat_name) || t(p.name) || t(a.name) || local || 'Kicket support';
  return t(p.support_name) || t(a.chat_name) || t(p.name) || t(a.name) || local || 'Support';
}
// Pure. Constant-time key check; false when no key is configured.
function keyOk(given, expected) {
  const a = Buffer.from(String(given || '')), b = Buffer.from(String(expected || ''));
  return b.length >= 16 && a.length === b.length && crypto.timingSafeEqual(a, b);
}
// Pure. Which tab a conversation belongs on.
function tabOf(t, now) {
  if (t.status === 'closed') return 'closed';
  const live = t.user_seen_at && now - new Date(t.user_seen_at).getTime() <= LIVE_MIN * 60 * 1000 && !t.live_ended_at;
  return live ? 'live' : 'open';
}
// Pure. An "on a computer" first name for the organizer's screen.
function firstName(n) { return String(n || '').trim().split(/\s+/)[0] || ''; }
// Pure. A small rate limit: at most max hits per key in windowMs.
function limiter(max, windowMs) {
  const hits = new Map();
  return (key, now) => {
    now = now || Date.now();
    const list = (hits.get(key) || []).filter(t => now - t < windowMs);
    if (list.length >= max) { hits.set(key, list); return false; }
    list.push(now); hits.set(key, list);
    if (hits.size > 5000) for (const k of hits.keys()) { hits.delete(k); if (hits.size < 2500) break; }
    return true;
  };
}

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function register(app, d) {
  // d: { pool (main DB), requireAdmin, sendMail, sendPush, pushReady(), fromAddress() }
  const url = process.env.KICKET_DATABASE_URL || '';
  const kpool = url ? new Pool({ connectionString: url, ssl: /\.railway\.internal|localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } }) : null;
  let ready = null;

  async function init() {
    if (!kpool) return false;
    await kpool.query(`CREATE TABLE IF NOT EXISTS kicket_conversations (
      id            TEXT PRIMARY KEY,
      organizer_id  INTEGER NOT NULL,
      source_host   TEXT NOT NULL DEFAULT '',
      email         TEXT NOT NULL,
      name          TEXT,
      subject       TEXT,
      status        TEXT NOT NULL DEFAULT 'open',
      reply_url     TEXT,
      user_seen_at  TIMESTAMPTZ,
      live_ended_at TIMESTAMPTZ,
      emailed_at    TIMESTAMPTZ,
      created_at    TIMESTAMPTZ DEFAULT NOW(),
      updated_at    TIMESTAMPTZ DEFAULT NOW())`);
    await kpool.query(`CREATE INDEX IF NOT EXISTS kicket_conv_org ON kicket_conversations (source_host, organizer_id, updated_at DESC)`);
    // Website visitors have no organizer id: kind 'visitor', their phone, and a token hash.
    await kpool.query(`ALTER TABLE kicket_conversations ALTER COLUMN organizer_id DROP NOT NULL`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'organizer'`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS phone TEXT`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS visitor_hash TEXT`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS page TEXT`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS profile JSONB NOT NULL DEFAULT '{}'::jsonb`);
    await kpool.query(`ALTER TABLE kicket_conversations ADD COLUMN IF NOT EXISTS copy_sent_at TIMESTAMPTZ`);
    await kpool.query(`CREATE UNIQUE INDEX IF NOT EXISTS kicket_conv_visitor ON kicket_conversations (visitor_hash) WHERE visitor_hash IS NOT NULL`);
    await kpool.query(`CREATE TABLE IF NOT EXISTS kicket_messages (
      id           SERIAL PRIMARY KEY,
      conv_id      TEXT NOT NULL REFERENCES kicket_conversations(id) ON DELETE CASCADE,
      sender_type  TEXT NOT NULL,
      sender_name  TEXT,
      sender_email TEXT,
      body         TEXT NOT NULL,
      created_at   TIMESTAMPTZ DEFAULT NOW())`);
    await kpool.query(`CREATE INDEX IF NOT EXISTS kicket_msg_conv ON kicket_messages (conv_id, created_at)`);
    await kpool.query(`CREATE TABLE IF NOT EXISTS kicket_presence (
      admin_id  INTEGER PRIMARY KEY,
      status    TEXT NOT NULL DEFAULT 'offline',
      last_seen TIMESTAMPTZ)`);
    await agentProfiles.ensureSchema(d.pool).catch(e => console.error('[kicket] agent profiles:', e.message));
    return true;
  }
  const db = () => (ready || (ready = init().catch(e => { console.error('[kicket] init:', e.message); ready = null; return false; })));
  const NOT_SET = 'Kicket support isn\'t connected yet (no Kicket database).';

  // ── Names and photos (dashboard My profile, kept in agent_profiles) ──
  async function profilesFor(emails) {
    const list = [...new Set(emails.filter(Boolean).map(e => String(e).toLowerCase()))];
    if (!list.length) return new Map();
    const r = await d.pool.query(
      `SELECT LOWER(email) AS email, name, support_name, kicket_name, (kicket_photo <> '' OR photo <> '') AS has_photo,
              EXTRACT(EPOCH FROM updated_at)::bigint AS v
         FROM agent_profiles WHERE LOWER(email) = ANY($1::text[])`, [list]).catch(() => ({ rows: [] }));
    return new Map(r.rows.map(x => [x.email, x]));
  }
  // base: this desk's own address, for photo links the organizer's page loads.
  const photoUrl = (base, email, prof) => (prof && prof.has_photo ? base + '/kicket/agent-photo/' + photoId(email) + '?v=' + prof.v : '');
  const baseOf = (req) => 'https://' + String(req.get('host') || '').replace(/[^a-z0-9.\-:]/gi, '');

  // ── Who is taking Kicket chats ──
  async function answerers() {
    const rows = (await kpool.query(`SELECT admin_id, status, last_seen FROM kicket_presence WHERE status='online'`)).rows;
    const now = Date.now();
    const on = rows.filter(r => isOnline(r, now));
    if (!on.length) return [];
    const admins = (await d.pool.query(
      `SELECT id, name, email, chat_name, dashboard_pages FROM admin_users WHERE id = ANY($1)`, [on.map(r => r.admin_id)])).rows;
    return admins.filter(a => canUseKicket(a.dashboard_pages));
  }
  async function nameOf(a) {
    const prof = (await profilesFor([a && a.email])).get(String((a && a.email) || '').toLowerCase());
    return pickName(a, prof, 'kicket');
  }
  // For the organizer's / visitor's screen: who's online, first names and photos.
  async function onlineFor(base) {
    const on = await answerers();
    const profs = await profilesFor(on.map(a => a.email));
    const team = on.slice(0, 3).map(a => {
      const p = profs.get(String(a.email || '').toLowerCase());
      return { name: firstName(pickName(a, p, 'kicket')), photo: photoUrl(base, a.email, p) };
    }).filter(t => t.name);
    return { online: on.length > 0, names: team.map(t => t.name), team };
  }

  // Phone alerts: people who can open the Kicket page, with "Kicket" alerts on.
  // ids: only these people (whoever answered last); else everyone allowed.
  async function push(title, body, ids) {
    try {
      if (!d.pushReady()) return;
      const params = [];
      let only = '';
      if (ids && ids.length) { params.push(ids); only = ` AND a.id = ANY($1)`; }
      const subs = (await d.pool.query(
        `SELECT s.* FROM push_subscriptions s JOIN admin_users a ON a.id = s.admin_id
          WHERE COALESCE(a.push_kicket, TRUE) = TRUE
            AND (a.dashboard_pages IS NULL OR 'kicket' = ANY(string_to_array(a.dashboard_pages, ',')))${only}`, params)).rows;
      await d.sendPush(subs, { title, body: String(body || '').slice(0, 180), url: '/#kicket', category: 'kicket' });
    } catch (e) { console.error('[kicket] push:', e.message); }
  }
  // Buzz whoever answered last in this conversation; before anyone has, everyone on Kicket.
  async function buzz(conv, fresh, title, body) {
    const last = fresh ? null : (await kpool.query(
      `SELECT sender_email FROM kicket_messages WHERE conv_id=$1 AND sender_type='agent' ORDER BY created_at DESC LIMIT 1`, [conv.id])).rows[0];
    let ids = null;
    if (last && last.sender_email) {
      const a = (await d.pool.query(`SELECT id FROM admin_users WHERE LOWER(email)=LOWER($1)`, [last.sender_email])).rows[0];
      if (a) ids = [a.id];
    }
    push(title, body, ids);
  }

  // ── Hooks, from the Kicket back end and the kicket.app worker ──
  function hook(path, fn) {
    app.post('/api/hooks/' + path, async (req, res) => {
      try {
        if (!keyOk(req.headers['x-kicket-key'], process.env.KICKET_SUPPORT_KEY)) return res.status(401).json({ ok: false, reason: 'Invalid key' });
        if (!(await db())) return res.json({ ok: false, reason: NOT_SET });
        await fn(req, res, cap(req.body && req.body.host, 120).toLowerCase());
      } catch (e) {
        console.error('[kicket hook ' + path + ']', e.message);
        res.json({ ok: false, reason: 'Server error' });
      }
    });
  }

  // The conversation's messages after id `after`, for the person who wrote in.
  // convSql picks the conversations (an organizer sees all of theirs).
  async function threadOut(req, conv, convSql, convArgs) {
    const base = baseOf(req);
    const watching = !!(req.body && req.body.watching);
    const prevSeen = conv.user_seen_at;
    if (watching) await kpool.query(`UPDATE kicket_conversations SET user_seen_at=NOW() WHERE id=$1`, [conv.id]);
    const after = Math.max(0, parseInt(req.body && req.body.after, 10) || 0);
    const msgs = (await kpool.query(
      `SELECT id, sender_type, sender_name, sender_email, body, created_at FROM kicket_messages
        WHERE conv_id IN (${convSql}) AND id > $${convArgs.length + 1} ORDER BY id DESC LIMIT 100`,
      [...convArgs, after])).rows.reverse();
    const unread = watching ? 0 : (await kpool.query(
      `SELECT COUNT(*)::int AS c FROM kicket_messages WHERE conv_id=$1 AND sender_type='agent' AND created_at > COALESCE($2::timestamptz, 'epoch'::timestamptz)`,
      [conv.id, prevSeen])).rows[0].c;
    const profs = await profilesFor(msgs.filter(m => m.sender_type === 'agent').map(m => m.sender_email));
    return { status: conv.status, unread,
      messages: msgs.map(m => ({ id: m.id, mine: m.sender_type === 'user', name: m.sender_type === 'user' ? '' : (m.sender_name || 'Kicket support'),
        photo: m.sender_type === 'agent' ? photoUrl(base, m.sender_email, profs.get(String(m.sender_email || '').toLowerCase())) : '',
        system: m.sender_type === 'system', body: m.body, at: m.created_at })) };
  }

  // Is anyone here? The chat shows a green dot, names and photos.
  hook('kicketStatus', async (req, res) => {
    res.json(Object.assign({ ok: true }, await onlineFor(baseOf(req))));
  });

  // The organizer's conversation so far, and newer messages with after=<id>.
  // Asking is also the organizer being on the page (live) and seeing replies.
  hook('kicketThread', async (req, res, host) => {
    const org = cleanOrganizer(req.body && req.body.organizer);
    if (!org) return res.json({ ok: false, reason: 'Who is asking?' });
    const conv = (await kpool.query(
      `SELECT * FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 ORDER BY updated_at DESC LIMIT 1`, [host, org.id])).rows[0];
    const on = await onlineFor(baseOf(req));
    if (!conv) return res.json(Object.assign({ ok: true, messages: [], unread: 0 }, on));
    if (req.body && req.body.profile && req.body.watching) {
      await kpool.query(`UPDATE kicket_conversations SET profile=$2::jsonb WHERE id=$1`, [conv.id, JSON.stringify(cleanProfile(req.body.profile))]);
    }
    const out = await threadOut(req, conv, `SELECT id FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2`, [host, org.id]);
    res.json(Object.assign({ ok: true }, on, out));
  });

  // The organizer wrote. Joins their recent conversation (reopening it) or starts one.
  hook('kicketSend', async (req, res, host) => {
    const org = cleanOrganizer(req.body && req.body.organizer);
    if (!org) return res.json({ ok: false, reason: 'Who is asking?' });
    const body = cap(req.body && req.body.body, 4000);
    if (!body) return res.json({ ok: false, reason: 'Write a message first.' });
    const replyUrl = /^https:\/\//.test(String(req.body.replyUrl || '')) ? cap(req.body.replyUrl, 300) : null;
    const profile = JSON.stringify(cleanProfile(req.body.profile));
    let conv = (await kpool.query(
      `SELECT * FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 AND updated_at > NOW() - INTERVAL '${REOPEN_DAYS} days'
        ORDER BY updated_at DESC LIMIT 1`, [host, org.id])).rows[0];
    const fresh = !conv;
    if (!conv) {
      conv = (await kpool.query(
        `INSERT INTO kicket_conversations (id, organizer_id, source_host, email, name, subject, reply_url, user_seen_at, profile)
         VALUES ($1,$2,$3,$4,$5,$6,$7,NOW(),$8::jsonb) RETURNING *`,
        [crypto.randomUUID(), org.id, host, org.email, org.name, body.replace(/\s+/g, ' ').slice(0, 80), replyUrl, profile])).rows[0];
    } else {
      await kpool.query(
        `UPDATE kicket_conversations SET status='open', live_ended_at=NULL, user_seen_at=NOW(), updated_at=NOW(),
                email=$2, name=$3, reply_url=COALESCE($4, reply_url), profile=$5::jsonb WHERE id=$1`, [conv.id, org.email, org.name, replyUrl, profile]);
    }
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,'user',$2,$3,$4)`,
      [conv.id, org.name, org.email, body]);
    await buzz(conv, fresh, '🎟 Kicket · ' + org.name, body);
    const on = await answerers();
    res.json({ ok: true, online: on.length > 0 });
  });

  // ── Website visitors (kicket.app, not signed in) ──
  const startsByIp = limiter(5, 60 * 60 * 1000);
  const startsByEmail = limiter(5, 60 * 60 * 1000);
  const sendsByConv = limiter(30, 10 * 60 * 1000);
  const visitorConv = async (token) => {
    const t = String(token || '');
    if (!/^[0-9a-f]{64}$/.test(t)) return null;
    return (await kpool.query(`SELECT * FROM kicket_conversations WHERE visitor_hash=$1`, [sha(t)])).rows[0] || null;
  };

  // A visitor's first message: their details and what they want.
  hook('kicketVisitorStart', async (req, res) => {
    const v = cleanVisitor(req.body);
    if (!v.ok) return res.json(v);
    const body = cap(req.body.body, 4000);
    if (!body) return res.json({ ok: false, reason: 'Write your question first.' });
    const ip = line(req.body.ip, 60) || 'none';
    if (!startsByIp(ip) || !startsByEmail(v.email)) return res.json({ ok: false, reason: 'That\'s a lot of chats. Wait a while, or email us.' });
    const page = httpsUrl(req.body.page, 300) || null;
    const token = crypto.randomBytes(32).toString('hex');
    const conv = (await kpool.query(
      `INSERT INTO kicket_conversations (id, organizer_id, kind, source_host, email, name, phone, subject, reply_url, page, visitor_hash, user_seen_at)
       VALUES ($1,NULL,'visitor',$2,$3,$4,$5,$6,$7,$8,$9,NOW()) RETURNING *`,
      [crypto.randomUUID(), VISITOR_HOST, v.email, v.name, v.phone, body.replace(/\s+/g, ' ').slice(0, 80), 'https://kicket.app/?chat=open', page, sha(token)])).rows[0];
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,'user',$2,$3,$4)`,
      [conv.id, v.name, v.email, body]);
    await buzz(conv, true, '🎟 Kicket website · ' + v.name, body);
    res.json(Object.assign({ ok: true, token }, await onlineFor(baseOf(req))));
  });

  hook('kicketVisitorThread', async (req, res) => {
    const conv = await visitorConv(req.body && req.body.token);
    if (!conv) return res.json({ ok: false, gone: true, reason: 'That chat has ended. Start a new one.' });
    const on = await onlineFor(baseOf(req));
    const out = await threadOut(req, conv, `SELECT $1::text`, [conv.id]);
    res.json(Object.assign({ ok: true, name: conv.name }, on, out));
  });

  hook('kicketVisitorSend', async (req, res) => {
    const conv = await visitorConv(req.body && req.body.token);
    if (!conv) return res.json({ ok: false, gone: true, reason: 'That chat has ended. Start a new one.' });
    const body = cap(req.body.body, 4000);
    if (!body) return res.json({ ok: false, reason: 'Write a message first.' });
    if (!sendsByConv(conv.id)) return res.json({ ok: false, reason: 'That\'s a lot of messages. Wait a few minutes.' });
    await kpool.query(`UPDATE kicket_conversations SET status='open', live_ended_at=NULL, user_seen_at=NOW(), updated_at=NOW() WHERE id=$1`, [conv.id]);
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,'user',$2,$3,$4)`,
      [conv.id, conv.name, conv.email, body]);
    await buzz(conv, false, '🎟 Kicket website · ' + conv.name, body);
    const on = await answerers();
    res.json({ ok: true, online: on.length > 0 });
  });

  // ── Support people's photos, for Kicket screens (public: they're shown to customers) ──
  app.get('/kicket/agent-photo/:id', async (req, res) => {
    try {
      const id = String(req.params.id || '');
      if (!/^[0-9a-f]{16}$/.test(id)) return res.status(404).end();
      const rows = (await d.pool.query(`SELECT email, kicket_photo, photo FROM agent_profiles WHERE kicket_photo <> '' OR photo <> ''`).catch(() => ({ rows: [] }))).rows;
      const row = rows.find(r => photoId(r.email) === id);
      const p = row ? (row.kicket_photo || row.photo) : '';
      if (!p) return res.status(404).end();
      res.set('Cache-Control', 'public, max-age=3600');
      const m = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(p);
      if (m) return res.type(m[1]).send(Buffer.from(m[2], 'base64'));
      if (/^https:\/\//.test(p)) return res.redirect(302, p);
      res.status(404).end();
    } catch (e) { res.status(404).end(); }
  });

  // ── The Kicket page, for support people ──
  const admin = (path) => [path, d.requireAdmin, async (req, res, next) => {
    try {
      const row = (await d.pool.query(`SELECT dashboard_pages FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0];
      if (!canUseKicket(row && row.dashboard_pages)) return res.status(403).json({ ok: false, reason: 'Kicket support isn\'t one of your pages.' });
      if (!(await db())) return res.json({ ok: false, reason: NOT_SET, notConnected: true });
      next();
    } catch (e) { console.error('[kicket]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  }];

  // The list for a tab, my status, who else is on, and counts. Calling it is
  // also the page checking in, which keeps someone Online.
  app.get(...admin('/api/kicket'), async (req, res) => {
    try {
      // idle=1: the page has been hidden or untouched for IDLE_MIN, so it doesn't
      // count as being here: customers see this person as away until they're back.
      const idle = req.query.idle === '1';
      const me = (await kpool.query(idle ? `SELECT status FROM kicket_presence WHERE admin_id=$1`
        : `UPDATE kicket_presence SET last_seen=NOW() WHERE admin_id=$1 RETURNING status`, [req.admin.id])).rows[0];
      const tab = cleanTab(req.query.tab);
      const q = cap(req.query.q, 80).toLowerCase();
      const rows = (await kpool.query(
        `SELECT c.*, lm.sender_type AS last_from, lm.sender_name AS last_name, lm.body AS last_body, lm.created_at AS last_at
           FROM kicket_conversations c
           LEFT JOIN LATERAL (SELECT sender_type, sender_name, body, created_at FROM kicket_messages m
                               WHERE m.conv_id=c.id AND m.sender_type<>'system' ORDER BY created_at DESC LIMIT 1) lm ON TRUE
          WHERE ($1 = '' OR LOWER(c.name) LIKE $2 OR LOWER(c.email) LIKE $2 OR LOWER(c.subject) LIKE $2
                 OR LOWER(COALESCE(c.profile->>'business','')) LIKE $2 OR COALESCE(c.phone,'') LIKE $2)
            AND (c.status <> 'closed' OR $3)
          ORDER BY c.updated_at DESC LIMIT 300`, [q, '%' + q + '%', tab === 'closed'])).rows;
      const now = Date.now();
      const counts = { live: 0, open: 0, closed: 0, waiting: 0 };
      rows.forEach(r => { r.tab = tabOf(r, now); counts[r.tab]++; if (r.tab !== 'closed' && r.last_from === 'user') counts.waiting++; });
      const list = rows.filter(r => r.tab === tab).slice(0, 100).map(r => ({
        id: r.id, name: r.name, email: r.email, subject: r.subject, status: r.status, updated_at: r.updated_at,
        kind: r.kind || 'organizer', business: (r.profile && r.profile.business) || '',
        last_from: r.last_from, last_name: r.last_name, last_body: r.last_body, last_at: r.last_at }));
      const pres = (await kpool.query(`SELECT admin_id, status, last_seen FROM kicket_presence WHERE status<>'offline'`)).rows
        .filter(r => now - new Date(r.last_seen).getTime() <= PRESENCE_SEC * 1000);
      const admins = pres.length ? (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id = ANY($1)`, [pres.map(p => p.admin_id)])).rows : [];
      const meRow = (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0] || req.admin;
      const profs = await profilesFor([...admins.map(a => a.email), meRow.email]);
      const team = pres.map(p => { const a = admins.find(n => n.id === p.admin_id); return { name: pickName(a, profs.get(String((a && a.email) || '').toLowerCase()), 'kicket'), status: p.status, me: p.admin_id === req.admin.id }; });
      res.json({ ok: true, status: (me && me.status) || 'offline', idle, tab, list, counts, team,
        myName: pickName(meRow, profs.get(String(meRow.email || '').toLowerCase()), 'kicket') });
    } catch (e) { console.error('[kicket list]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  });

  app.post(...admin('/api/kicket/presence'), async (req, res) => {
    try {
      const status = cleanStatus(req.body && req.body.status);
      if (!status) return res.json({ ok: false, reason: 'Status is online, away or offline.' });
      await kpool.query(`INSERT INTO kicket_presence (admin_id, status, last_seen) VALUES ($1,$2,NOW())
                         ON CONFLICT (admin_id) DO UPDATE SET status=EXCLUDED.status, last_seen=NOW()`, [req.admin.id, status]);
      res.json({ ok: true, status });
    } catch (e) { console.error('[kicket presence]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  });

  const convById = async (id) => (/^[0-9a-f-]{36}$/i.test(String(id)) ? (await kpool.query(`SELECT * FROM kicket_conversations WHERE id=$1`, [id])).rows[0] : null);

  app.get(...admin('/api/kicket/:id'), async (req, res) => {
    try {
      const c = await convById(req.params.id);
      if (!c) return res.json({ ok: false, reason: 'Not found' });
      const since = req.query.since ? new Date(String(req.query.since)) : null;
      const msgs = (await kpool.query(
        `SELECT id, sender_type, sender_name, sender_email, body, created_at FROM kicket_messages
          WHERE conv_id=$1 AND ($2::timestamptz IS NULL OR created_at > $2) ORDER BY created_at ASC`,
        [c.id, since && !isNaN(since) ? since.toISOString() : null])).rows;
      // Earlier chats: the same organizer, or for a visitor the same email.
      const earlier = (await kpool.query(
        c.kind === 'visitor'
          ? `SELECT COUNT(*)::int AS c FROM kicket_conversations WHERE LOWER(email)=LOWER($1) AND id<>$2`
          : `SELECT COUNT(*)::int AS c FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 AND id<>$3`,
        c.kind === 'visitor' ? [c.email, c.id] : [c.source_host, c.organizer_id, c.id])).rows[0].c;
      res.json({ ok: true, chat: { id: c.id, name: c.name, email: c.email, subject: c.subject, status: c.status,
        tab: tabOf(c, Date.now()), seenAt: c.user_seen_at, host: c.source_host, earlier,
        kind: c.kind || 'organizer', phone: c.phone || '', page: c.page || '', createdAt: c.created_at,
        profile: c.profile || {} }, messages: msgs });
    } catch (e) { console.error('[kicket one]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  });

  async function agentPost(c, a, body, type) {
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,$2,$3,$4,$5)`,
      [c.id, type, await nameOf(a), a.email, body]);
  }

  app.post(...admin('/api/kicket/:id/reply'), async (req, res) => {
    try {
      const c = await convById(req.params.id);
      if (!c) return res.json({ ok: false, reason: 'Not found' });
      const body = cap(req.body && req.body.body, 4000);
      if (!body) return res.json({ ok: false, reason: 'Write a reply first.' });
      const a = (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0] || req.admin;
      await agentPost(c, a, body, 'agent');
      await kpool.query(`UPDATE kicket_conversations SET status='open', updated_at=NOW(), live_ended_at=NULL WHERE id=$1`, [c.id]);
      res.json({ ok: true });
    } catch (e) { console.error('[kicket reply]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  });

  // Close: done. A new message from them opens it again. Reopen: back to open.
  for (const [act, sql, note] of [
    ['close', `status='closed', live_ended_at=NOW()`, 'This chat was closed. Write here any time and Kicket support will get back to you.'],
    ['reopen', `status='open'`, ''],
  ]) {
    app.post(...admin('/api/kicket/:id/' + act), async (req, res) => {
      try {
        const c = await convById(req.params.id);
        if (!c) return res.json({ ok: false, reason: 'Not found' });
        await kpool.query(`UPDATE kicket_conversations SET ${sql}, updated_at=NOW() WHERE id=$1`, [c.id]);
        let emailed = false;
        if (note && c.status !== 'closed') {
          const a = (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0] || req.admin;
          await agentPost(c, a, note, 'system');
          emailed = await sendCopy(c).catch(e => { console.error('[kicket copy]', e.message); return false; });
        }
        res.json({ ok: true, emailed });
      } catch (e) { console.error('[kicket ' + act + ']', e.message); res.json({ ok: false, reason: 'Server error' }); }
    });
  }

  // Closed: one email with the whole conversation (lib/closeEmail.js).
  async function sendCopy(c) {
    const msgs = (await kpool.query(
      `SELECT sender_type, sender_name, body, created_at FROM kicket_messages WHERE conv_id=$1 AND sender_type<>'system' ORDER BY created_at`, [c.id])).rows
      .map(m => ({ mine: m.sender_type === 'user', agent: m.sender_type === 'agent', who: m.sender_name, body: m.body, at: m.created_at }));
    if (!closeEmail.shouldSend(c.email, msgs, c.copy_sent_at)) return false;
    const visitor = c.kind === 'visitor';
    const html = closeEmail.transcriptHtml({ brand: 'Kicket support', logo: KICKET_LOGO, name: c.name, msgs,
      link: visitor ? 'https://kicket.app/?chat=open' : (c.reply_url || 'https://kicket.app'),
      linkText: visitor ? 'Chat with us again' : 'Open Help & chat',
      footer: visitor ? 'Questions later? Start a chat on kicket.app any time.' : 'Write in Help & chat in your Kicket dashboard any time and it opens again.' });
    await kpool.query(`UPDATE kicket_conversations SET copy_sent_at=NOW(), emailed_at=NOW() WHERE id=$1`, [c.id]);
    await d.sendMail({ to: c.email, subject: 'Your chat with Kicket support', html, from: d.fromAddress('Kicket support') });
    return true;
  }

  // ── Unseen replies go by email ──
  // Every minute: a conversation whose newest agent reply is older than
  // EMAIL_AFTER_SEC and newer than the person's last look (and than the
  // last email) gets one email with the replies they haven't seen.
  async function emailUnseen() {
    if (!(await db())) return;
    const rows = (await kpool.query(
      `SELECT c.*, MAX(m.created_at) AS last_agent FROM kicket_conversations c
         JOIN kicket_messages m ON m.conv_id=c.id AND m.sender_type='agent'
        WHERE m.created_at > COALESCE(c.user_seen_at, 'epoch') AND m.created_at > COALESCE(c.emailed_at, 'epoch')
        GROUP BY c.id HAVING MAX(m.created_at) < NOW() - INTERVAL '${EMAIL_AFTER_SEC} seconds' LIMIT 20`)).rows;
    for (const c of rows) {
      await kpool.query(`UPDATE kicket_conversations SET emailed_at=NOW() WHERE id=$1`, [c.id]);
      const msgs = (await kpool.query(
        `SELECT sender_name, body FROM kicket_messages WHERE conv_id=$1 AND sender_type='agent'
           AND created_at > GREATEST(COALESCE($2, 'epoch'::timestamptz), COALESCE($3, 'epoch'::timestamptz)) ORDER BY created_at`,
        [c.id, c.user_seen_at, c.emailed_at])).rows;
      if (!msgs.length) continue;
      await d.sendMail({ to: c.email, subject: 'Kicket support replied', html: emailHtml(c, msgs), from: d.fromAddress('Kicket support') }).catch(() => {});
    }
  }
  setInterval(() => { emailUnseen().catch(e => console.error('[kicket email]', e.message)); }, 60 * 1000);

  // ── Nobody answered yet: tell them they'll get an email ──
  // Once per wait: their newest message is WAIT_NOTE_MIN old with no reply and
  // no note since. A note, not a reply: it isn't emailed and doesn't count as
  // support answering (close copies).
  async function waitNotes() {
    if (!(await db())) return 0;
    const rows = (await kpool.query(
      `SELECT c.id, c.kind, c.email FROM kicket_conversations c
         JOIN LATERAL (SELECT sender_type, created_at FROM kicket_messages m WHERE m.conv_id=c.id AND m.sender_type<>'system'
                        ORDER BY created_at DESC, id DESC LIMIT 1) lm ON TRUE
        WHERE c.status<>'closed' AND lm.sender_type='user'
          AND lm.created_at < NOW() - INTERVAL '${WAIT_NOTE_MIN} minutes' AND lm.created_at > NOW() - INTERVAL '2 hours'
          AND NOT EXISTS (SELECT 1 FROM kicket_messages s WHERE s.conv_id=c.id AND s.sender_type='system' AND s.created_at > lm.created_at)
        LIMIT 20`)).rows;
    for (const c of rows) await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,'system','Kicket','',$2)`,
      [c.id, waitNoteText(c)]);
    return rows.length;
  }
  setInterval(() => { waitNotes().catch(e => console.error('[kicket wait note]', e.message)); }, 60 * 1000);

  db();
  return { connected: () => !!kpool, waitNotes };
}

// Pure. The email for replies someone hasn't seen.
// The Kicket logo for email headers: a PNG (email apps don't show SVG), drawn for
// the dark header, served by this desk (public/kicket-email-logo.png, 516x138).
const KICKET_LOGO = { src: String(process.env.DASHBOARD_URL || 'https://support-dashboard-production-72c8.up.railway.app').replace(/\/+$/, '') + '/kicket-email-logo.png',
  alt: 'Kicket', width: 150, height: 40 };

// Pure. The note when nobody has answered yet.
function waitNoteText(c) {
  const to = String((c && c.email) || '').trim();
  return (c && c.kind === 'visitor')
    ? 'Sorry for the wait. We\'ll email you' + (to ? ' at ' + to : '') + ' as soon as we reply, so you can close this.'
    : 'Sorry for the wait. We\'ll reply right here and email you' + (to ? ' at ' + to : '') + ' too, so you don\'t need to keep this open.';
}

function emailHtml(c, msgs) {
  const visitor = c.kind === 'visitor';
  const link = c.reply_url || 'https://kicket.app';
  return `<div style="font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;color:#111;">
        <div style="background:#0E0E0E;color:#C9A24A;padding:16px 20px;border-radius:10px 10px 0 0;font-weight:800;letter-spacing:.5px;">${closeEmail.headerHtml({ brand: 'Kicket', logo: KICKET_LOGO })}</div>
        <div style="border:1px solid #e5e5e5;border-top:0;padding:20px;border-radius:0 0 10px 10px;">
          <p style="margin:0 0 12px;">Hi ${esc(firstName(c.name) || 'there')}, Kicket support replied:</p>
          ${msgs.map(m => `<div style="border-left:3px solid #C9A24A;padding:6px 12px;margin:10px 0;white-space:pre-wrap;"><b>${esc(m.sender_name || 'Kicket support')}</b><br>${esc(m.body)}</div>`).join('')}
          <p style="margin:18px 0 0;"><a href="${esc(link)}" style="display:inline-block;background:#C9A24A;color:#111;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700;">${visitor ? 'Reply in the chat' : 'Reply in Help &amp; chat'}</a></p>
          <p style="color:#777;font-size:12px;margin-top:16px;">${visitor
            ? 'The chat opens on the phone or computer you wrote from. On another device, start a new chat on kicket.app and mention this one.'
            : 'Please reply from your Kicket dashboard, not to this email.'}</p>
        </div></div>`;
}

module.exports = { register, isOnline, canUseKicket, cleanOrganizer, cleanProfile, cleanVisitor, pickName, keyOk, tabOf, cleanStatus, cleanTab,
  firstName, limiter, photoId, emailHtml, waitNoteText, KICKET_LOGO, PRESENCE_SEC, LIVE_MIN, WAIT_NOTE_MIN, IDLE_MIN };
