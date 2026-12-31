'use strict';

// Agent photos (Jud, 2026-12-31): the Kronara dashboard keeps everyone's
// profile (photo, name, title) and sends a copy here over the bridge
// (POST /api/bridge/agent-profiles with SUPPORT_BRIDGE_TOKEN), after a
// change and every six hours. Support chats and ticket replies show the
// agent's photo from it. Only names, titles and photos come here: never a
// phone number or anything else private.
//
// Support names (Jud, 2026-12-31): My profile on the dashboard also sets the
// name shown in Kronara support chats (support_name), the name and photo shown
// to Kicket organizers and visitors (kicket_name, kicket_photo; blank = the
// Kronara one, then the profile photo). lib/kicketSupport.js and chatNameOf()
// in server.js read them.

const PHOTO_MAX = 450 * 1024;   // a 256 px picture as a data address, with room
const isEmail = (e) => /^[^\s@]{1,64}@[^\s@]{1,190}$/.test(e);
const line = (s, n) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n);

// A photo is an uploaded picture (data:image/jpeg|png|webp;base64,...) or an
// https address (kronara.app's team photos). Anything else: none.
function cleanPhoto(p) {
  const s = String(p || '');
  if (!s) return '';
  if (/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(s)) return s.length <= PHOTO_MAX ? s : '';
  try { const u = new URL(s); return u.protocol === 'https:' && s.length <= 500 && !/["'<>\s]/.test(s) ? u.href : ''; } catch (e) { return ''; }
}

// The dashboard's list -> rows to keep. At most 200 people, each once.
function cleanAgents(list) {
  const seen = new Set();
  const out = [];
  for (const a of Array.isArray(list) ? list.slice(0, 200) : []) {
    const email = String((a && a.email) || '').trim().toLowerCase();
    if (!isEmail(email) || seen.has(email)) continue;
    seen.add(email);
    out.push({ email, name: line(a.name, 80), title: line(a.title, 80), photo: cleanPhoto(a.photo),
      support_name: line(a.supportName, 40), kicket_name: line(a.kicketName, 40), kicket_photo: cleanPhoto(a.kicketPhoto) });
  }
  return out;
}

async function ensureSchema(pool) {
  await pool.query(`CREATE TABLE IF NOT EXISTS agent_profiles (
    email TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    photo TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  for (const c of ['support_name', 'kicket_name', 'kicket_photo']) {
    await pool.query(`ALTER TABLE agent_profiles ADD COLUMN IF NOT EXISTS ${c} TEXT NOT NULL DEFAULT ''`);
  }
}

function mount(app, { pool, bridgeTokenOk, requireAdmin, json }) {
  let ready = null;
  const schema = () => (ready = ready || ensureSchema(pool).catch((e) => { ready = null; throw e; }));

  // The whole list each time: anyone not in it any more is dropped.
  app.post('/api/bridge/agent-profiles', json || ((q, s, n) => n()), async (req, res) => {
    if (!bridgeTokenOk(req.headers['x-bridge-token'])) return res.status(401).json({ ok: false, reason: 'Invalid bridge token' });
    const agents = cleanAgents(req.body && req.body.agents);
    const client = await pool.connect();
    try {
      await schema();
      await client.query('BEGIN');
      await client.query(`DELETE FROM agent_profiles WHERE NOT (email = ANY($1::text[]))`, [agents.map((a) => a.email)]);
      for (const a of agents) {
        await client.query(`INSERT INTO agent_profiles (email, name, title, photo, support_name, kicket_name, kicket_photo, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,NOW())
          ON CONFLICT (email) DO UPDATE SET name=EXCLUDED.name, title=EXCLUDED.title, photo=EXCLUDED.photo,
            support_name=EXCLUDED.support_name, kicket_name=EXCLUDED.kicket_name, kicket_photo=EXCLUDED.kicket_photo, updated_at=NOW()`,
          [a.email, a.name, a.title, a.photo, a.support_name, a.kicket_name, a.kicket_photo]);
      }
      await client.query('COMMIT');
      res.json({ ok: true, saved: agents.length });
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      console.error('[agent-profiles]', e.message);
      res.status(500).json({ ok: false, reason: 'Could not save the team photos.' });
    } finally { client.release(); }
  });

  // For the support pages: email -> { name, title, photo }.
  app.get('/api/agent-profiles', requireAdmin, async (req, res) => {
    try {
      await schema();
      const r = await pool.query(`SELECT email, name, title, photo FROM agent_profiles`);
      res.set('Cache-Control', 'private, max-age=300');
      res.json({ ok: true, agents: Object.fromEntries(r.rows.map((x) => [x.email, { name: x.name, title: x.title, photo: x.photo }])) });
    } catch (e) {
      console.error('[agent-profiles]', e.message);
      res.json({ ok: true, agents: {} });
    }
  });
}

module.exports = { mount, cleanAgents, cleanPhoto, ensureSchema, PHOTO_MAX };
