// Agent photos (lib/agentProfiles.js): the dashboard's copy of names, titles
// and photos. What must NOT happen: anyone but the dashboard writing it, a
// phone number or other private field being kept, a photo that could run
// script (SVG, javascript:), or one that's huge.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const ap = require('../lib/agentProfiles');
let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; console.log('  ok    ' + m); };

const PNG = 'data:image/png;base64,' + Buffer.from('x'.repeat(300)).toString('base64');
const rows = ap.cleanAgents([
  { email: 'Rob@K.co', name: '  Robin  ', title: 'CTO', photo: PNG, phone: '780 555 0123', status: 'Off' },
  { email: 'rob@k.co', name: 'dupe' },
  { email: 'jud@k.co', name: 'Jud', photo: 'https://kronara.app/assets/team/a.jpg' },
  { email: 'jo@k.co', name: 'Jo', photo: '' },
  { email: 'not an email', name: 'x' },
]);
ok(rows.length === 3 && rows[0].email === 'rob@k.co' && rows[0].name === 'Robin', 'cleaned: lower-case emails, each once, trimmed names');
ok(rows.every((r) => Object.keys(r).sort().join() === 'email,kicket_name,kicket_photo,name,photo,support_name,title'), 'only names, title and photos are kept: never a phone or status');
const sn = ap.cleanAgents([{ email: 'jud@k.co', supportName: '  Jud  ', kicketName: 'Jud at Kicket', kicketPhoto: 'javascript:x' }])[0];
ok(sn.support_name === 'Jud' && sn.kicket_name === 'Jud at Kicket' && sn.kicket_photo === '', 'support names kept, a bad Kicket photo dropped');
ok(rows[0].photo === PNG && rows[1].photo === 'https://kronara.app/assets/team/a.jpg' && rows[2].photo === '', 'uploads, website photos, or none');
ok(ap.cleanPhoto('data:image/svg+xml;base64,PHN2Zz4=') === '', 'never SVG');
ok(ap.cleanPhoto('javascript:alert(1)') === '' && ap.cleanPhoto('http://kronara.app/a.jpg') === '', 'https only');
ok(ap.cleanPhoto('https://x.co/a.jpg" onerror="x') === '', 'no quotes in addresses');
ok(ap.cleanPhoto('data:image/png;base64,' + 'A'.repeat(ap.PHOTO_MAX)) === '', 'no huge photos');
ok(ap.cleanAgents(new Array(500).fill(0).map((_, i) => ({ email: 'p' + i + '@k.co' }))).length === 200, 'at most 200 people');

// The routes: only the dashboard (bridge token) writes; signed-in support people read.
const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'agentProfiles.js'), 'utf8');
ok(/app\.post\('\/api\/bridge\/agent-profiles'[\s\S]*?if \(!bridgeTokenOk\(req\.headers\['x-bridge-token'\]\)\) return res\.status\(401\)/.test(src), 'writing needs the bridge token');
ok(/app\.get\('\/api\/agent-profiles', requireAdmin,/.test(src), 'reading needs a signed-in support person');
const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
ok(/require\('\.\/lib\/agentProfiles'\)\.mount\(app, \{ pool, bridgeTokenOk, requireAdmin \}\)/.test(server), 'mounted');
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
ok((html.match(/agentFace_\(m\.sender_email, m\.sender_name, 22\)/g) || []).length >= 3, 'ticket replies (both views) and live chat show the agent photo');
ok(/esc\(a\.photo\)/.test(html) && /esc\(ini\)/.test(html), 'escaped');
ok((html.match(/loadAgents_\(\);\n\s*loadDashboard\(\);/g) || []).length === 2, 'loaded on sign-in both ways');

// A fake pool: the whole list replaces what was there.
(async () => {
  const q = [];
  const client = { query: async (sql, p) => { q.push([sql.replace(/\s+/g, ' ').trim().slice(0, 40), p]); return { rows: [] }; }, release() {} };
  const pool = { connect: async () => client, query: async () => ({ rows: [{ email: 'rob@k.co', name: 'Robin', title: 'CTO', photo: PNG }] }) };
  const routes = {};
  const app = { post: (p, ...h) => { routes['POST ' + p] = h[h.length - 1]; }, get: (p, ...h) => { routes['GET ' + p] = h[h.length - 1]; } };
  ap.mount(app, { pool, bridgeTokenOk: (t) => t === 'tok', requireAdmin: (q2, s, nx) => nx() });
  const res = () => { const r = { code: 200, body: null, status(c) { r.code = c; return r; }, json(b) { r.body = b; return r; }, set() { return r; } }; return r; };
  let r = res(); await routes['POST /api/bridge/agent-profiles']({ headers: { 'x-bridge-token': 'nope' }, body: { agents: [] } }, r);
  ok(r.code === 401 && !q.length, 'a wrong token writes nothing');
  r = res(); await routes['POST /api/bridge/agent-profiles']({ headers: { 'x-bridge-token': 'tok' }, body: { agents: [{ email: 'rob@k.co', name: 'Robin', photo: PNG, phone: '1' }] } }, r);
  ok(r.body.ok && r.body.saved === 1, 'saved');
  ok(q.some(([s, p]) => /^DELETE FROM agent_profiles/.test(s) && p[0].join() === 'rob@k.co'), 'people no longer on the team are dropped');
  r = res(); await routes['GET /api/agent-profiles']({ headers: {} }, r);
  ok(r.body.agents['rob@k.co'].photo === PNG, 'read back for the support pages');
  console.log('agent-profiles: all ' + n + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
