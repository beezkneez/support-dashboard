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
// three /api/hooks/kicket* routes with KICKET_SUPPORT_KEY. The organizer's
// page asks it every few seconds while open, so replies need no callback.
// Replies an organizer hasn't seen within a few minutes are emailed to them.

const crypto = require('crypto');
const { Pool } = require('pg');

const PRESENCE_SEC = 120;   // the page checks in every 30s
const LIVE_MIN = 10;        // an organizer who asked within this long is "on the page"
const EMAIL_AFTER_SEC = 180; // an unseen reply is emailed after this long
const REOPEN_DAYS = 7;      // a new message within this long joins their last conversation
const STATUSES = ['online', 'away', 'offline'];
const TABS = ['live', 'open', 'closed'];

const cap = (v, n) => String(v == null ? '' : v).replace(/\r\n/g, '\n').trim().slice(0, n);
const cleanStatus = (s) => { const v = String(s || '').toLowerCase(); return STATUSES.includes(v) ? v : null; };
const cleanTab = (s) => (TABS.includes(String(s)) ? String(s) : 'live');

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
  if (!(id > 0) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return { id, email, name: cap(x.name, 120) || email.split('@')[0] };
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
    return true;
  }
  const db = () => (ready || (ready = init().catch(e => { console.error('[kicket] init:', e.message); ready = null; return false; })));
  const NOT_SET = 'Kicket support isn\'t connected yet (no Kicket database).';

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
  const shownName = (a) => (a && (a.chat_name || a.name || a.email)) || 'Kicket support';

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

  // ── Hooks, from the Kicket back end ──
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

  // Is anyone here? The organizer's chat shows a green dot and names.
  hook('kicketStatus', async (req, res) => {
    const on = await answerers();
    res.json({ ok: true, online: on.length > 0, names: on.map(a => firstName(shownName(a))).filter(Boolean).slice(0, 3) });
  });

  // The organizer's conversation so far, and newer messages with after=<id>.
  // Asking is also the organizer being on the page (live) and seeing replies.
  hook('kicketThread', async (req, res, host) => {
    const org = cleanOrganizer(req.body && req.body.organizer);
    if (!org) return res.json({ ok: false, reason: 'Who is asking?' });
    const conv = (await kpool.query(
      `SELECT * FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 ORDER BY updated_at DESC LIMIT 1`, [host, org.id])).rows[0];
    const on = await answerers();
    const online = on.length > 0, names = on.map(a => firstName(shownName(a))).filter(Boolean).slice(0, 3);
    if (!conv) return res.json({ ok: true, online, names, messages: [], unread: 0 });
    const watching = !!(req.body && req.body.watching);
    const prevSeen = conv.user_seen_at;
    if (watching) await kpool.query(`UPDATE kicket_conversations SET user_seen_at=NOW() WHERE id=$1`, [conv.id]);
    // after: the newest message id the page already has (ids only grow).
    const after = Math.max(0, parseInt(req.body && req.body.after, 10) || 0);
    const msgs = (await kpool.query(
      `SELECT id, sender_type, sender_name, body, created_at FROM kicket_messages
        WHERE conv_id IN (SELECT id FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2)
          AND id > $3 ORDER BY id DESC LIMIT 100`,
      [host, org.id, after])).rows.reverse();
    const unread = watching ? 0 : (await kpool.query(
      `SELECT COUNT(*)::int AS c FROM kicket_messages WHERE conv_id=$1 AND sender_type='agent' AND created_at > COALESCE($2::timestamptz, 'epoch'::timestamptz)`,
      [conv.id, prevSeen])).rows[0].c;
    res.json({ ok: true, online, names, status: conv.status, unread,
      messages: msgs.map(m => ({ id: m.id, mine: m.sender_type === 'user', name: m.sender_type === 'user' ? '' : (m.sender_name || 'Kicket support'),
        system: m.sender_type === 'system', body: m.body, at: m.created_at })) });
  });

  // The organizer wrote. Joins their recent conversation (reopening it) or starts one.
  hook('kicketSend', async (req, res, host) => {
    const org = cleanOrganizer(req.body && req.body.organizer);
    if (!org) return res.json({ ok: false, reason: 'Who is asking?' });
    const body = cap(req.body && req.body.body, 4000);
    if (!body) return res.json({ ok: false, reason: 'Write a message first.' });
    const replyUrl = /^https:\/\//.test(String(req.body.replyUrl || '')) ? cap(req.body.replyUrl, 300) : null;
    let conv = (await kpool.query(
      `SELECT * FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 AND updated_at > NOW() - INTERVAL '${REOPEN_DAYS} days'
        ORDER BY updated_at DESC LIMIT 1`, [host, org.id])).rows[0];
    const fresh = !conv;
    if (!conv) {
      conv = (await kpool.query(
        `INSERT INTO kicket_conversations (id, organizer_id, source_host, email, name, subject, reply_url, user_seen_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,NOW()) RETURNING *`,
        [crypto.randomUUID(), org.id, host, org.email, org.name, body.replace(/\s+/g, ' ').slice(0, 80), replyUrl])).rows[0];
    } else {
      await kpool.query(
        `UPDATE kicket_conversations SET status='open', live_ended_at=NULL, user_seen_at=NOW(), updated_at=NOW(),
                email=$2, name=$3, reply_url=COALESCE($4, reply_url) WHERE id=$1`, [conv.id, org.email, org.name, replyUrl]);
    }
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,'user',$2,$3,$4)`,
      [conv.id, org.name, org.email, body]);
    // Buzz whoever answered last; before anyone has, everyone on Kicket.
    const last = fresh ? null : (await kpool.query(
      `SELECT sender_email FROM kicket_messages WHERE conv_id=$1 AND sender_type='agent' ORDER BY created_at DESC LIMIT 1`, [conv.id])).rows[0];
    let ids = null;
    if (last && last.sender_email) {
      const a = (await d.pool.query(`SELECT id FROM admin_users WHERE LOWER(email)=LOWER($1)`, [last.sender_email])).rows[0];
      if (a) ids = [a.id];
    }
    push('🎟 Kicket · ' + org.name, body, ids);
    const on = await answerers();
    res.json({ ok: true, online: on.length > 0 });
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
      const me = (await kpool.query(`UPDATE kicket_presence SET last_seen=NOW() WHERE admin_id=$1 RETURNING status`, [req.admin.id])).rows[0];
      const tab = cleanTab(req.query.tab);
      const q = cap(req.query.q, 80).toLowerCase();
      const rows = (await kpool.query(
        `SELECT c.*, lm.sender_type AS last_from, lm.sender_name AS last_name, lm.body AS last_body, lm.created_at AS last_at
           FROM kicket_conversations c
           LEFT JOIN LATERAL (SELECT sender_type, sender_name, body, created_at FROM kicket_messages m
                               WHERE m.conv_id=c.id AND m.sender_type<>'system' ORDER BY created_at DESC LIMIT 1) lm ON TRUE
          WHERE ($1 = '' OR LOWER(c.name) LIKE $2 OR LOWER(c.email) LIKE $2 OR LOWER(c.subject) LIKE $2)
            AND (c.status <> 'closed' OR $3)
          ORDER BY c.updated_at DESC LIMIT 300`, [q, '%' + q + '%', tab === 'closed'])).rows;
      const now = Date.now();
      const counts = { live: 0, open: 0, closed: 0, waiting: 0 };
      rows.forEach(r => { r.tab = tabOf(r, now); counts[r.tab]++; if (r.tab !== 'closed' && r.last_from === 'user') counts.waiting++; });
      const list = rows.filter(r => r.tab === tab).slice(0, 100).map(r => ({
        id: r.id, name: r.name, email: r.email, subject: r.subject, status: r.status, updated_at: r.updated_at,
        last_from: r.last_from, last_name: r.last_name, last_body: r.last_body, last_at: r.last_at }));
      const pres = (await kpool.query(`SELECT admin_id, status, last_seen FROM kicket_presence WHERE status<>'offline'`)).rows
        .filter(r => now - new Date(r.last_seen).getTime() <= PRESENCE_SEC * 1000);
      const names = pres.length ? (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id = ANY($1)`, [pres.map(p => p.admin_id)])).rows : [];
      const team = pres.map(p => { const a = names.find(n => n.id === p.admin_id); return { name: shownName(a), status: p.status, me: p.admin_id === req.admin.id }; });
      res.json({ ok: true, status: (me && me.status) || 'offline', tab, list, counts, team });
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
      const earlier = (await kpool.query(
        `SELECT COUNT(*)::int AS c FROM kicket_conversations WHERE source_host=$1 AND organizer_id=$2 AND id<>$3`,
        [c.source_host, c.organizer_id, c.id])).rows[0].c;
      res.json({ ok: true, chat: { id: c.id, name: c.name, email: c.email, subject: c.subject, status: c.status,
        tab: tabOf(c, Date.now()), seenAt: c.user_seen_at, host: c.source_host, earlier }, messages: msgs });
    } catch (e) { console.error('[kicket one]', e.message); res.json({ ok: false, reason: 'Server error' }); }
  });

  async function agentPost(c, a, body, type) {
    await kpool.query(`INSERT INTO kicket_messages (conv_id, sender_type, sender_name, sender_email, body) VALUES ($1,$2,$3,$4,$5)`,
      [c.id, type, shownName(a), a.email, body]);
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
        if (note && c.status !== 'closed') {
          const a = (await d.pool.query(`SELECT id, name, email, chat_name FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0] || req.admin;
          await agentPost(c, a, note, 'system');
        }
        res.json({ ok: true });
      } catch (e) { console.error('[kicket ' + act + ']', e.message); res.json({ ok: false, reason: 'Server error' }); }
    });
  }

  // ── Unseen replies go by email ──
  // Every minute: a conversation whose newest agent reply is older than
  // EMAIL_AFTER_SEC and newer than the organizer's last look (and than the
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
      const link = c.reply_url || 'https://kicket.app';
      const html = `<div style="font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;color:#111;">
        <div style="background:#0E0E0E;color:#C9A24A;padding:16px 20px;border-radius:10px 10px 0 0;font-weight:800;letter-spacing:.5px;">Kicket</div>
        <div style="border:1px solid #e5e5e5;border-top:0;padding:20px;border-radius:0 0 10px 10px;">
          <p style="margin:0 0 12px;">Hi ${esc(firstName(c.name) || 'there')}, Kicket support replied:</p>
          ${msgs.map(m => `<div style="border-left:3px solid #C9A24A;padding:6px 12px;margin:10px 0;white-space:pre-wrap;"><b>${esc(m.sender_name || 'Kicket support')}</b><br>${esc(m.body)}</div>`).join('')}
          <p style="margin:18px 0 0;"><a href="${esc(link)}" style="display:inline-block;background:#C9A24A;color:#111;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700;">Reply in Help &amp; chat</a></p>
          <p style="color:#777;font-size:12px;margin-top:16px;">Please reply from your Kicket dashboard, not to this email.</p>
        </div></div>`;
      await d.sendMail({ to: c.email, subject: 'Kicket support replied', html, from: d.fromAddress('Kicket support') }).catch(() => {});
    }
  }
  setInterval(() => { emailUnseen().catch(e => console.error('[kicket email]', e.message)); }, 60 * 1000);

  db();
  return { connected: () => !!kpool };
}

module.exports = { register, isOnline, canUseKicket, cleanOrganizer, keyOk, tabOf, cleanStatus, cleanTab, firstName, PRESENCE_SEC, LIVE_MIN };
