// Team chat on the Kronara dashboard (2026-12-29) sends its phone alerts
// through here: bridge secret only, named people only, their own switch, and
// a tap opens that conversation on the dashboard.
const fs = require('fs'), path = require('path'), vm = require('vm');
const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const swSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'sw.js'), 'utf8');
let n = 0, fails = 0; const ok = (c, l) => { n++; if (!c) { fails++; console.log('  FAIL  ' + l); } };
const route = srv.slice(srv.indexOf("app.post('/api/push/team-chat'"), srv.indexOf("app.get('/api/push/key'"));
ok(route.length > 100, 'the route exists');
ok(/^app\.post\('\/api\/push\/team-chat', async \(req, res\) => \{\s+if \(!bridgeTokenOk\(req\.headers\['x-bridge-token'\]\)\) return res\.status\(401\)/.test(route), 'bridge secret checked first, before anything else');
ok(route.includes('LOWER(a.email) = ANY($1::text[])') && route.includes('COALESCE(a.push_chat, TRUE) = TRUE'), 'only the named people, and only with chat alerts on');
ok(route.includes("category: 'chat', convo"), 'tells the phone which conversation');
ok(/ADD COLUMN IF NOT EXISTS push_chat BOOLEAN DEFAULT TRUE/.test(srv), 'each person has a switch');
ok(/const allowed = \[[^\]]*'push_chat'/.test(srv) && srv.includes('COALESCE(push_chat,TRUE) AS push_chat'), 'the switch can be read and saved');
ok(pg.includes("row('push_chat'"), 'My phone alerts has the switch');
{ const sw = require('fs').readFileSync(require('path').join(__dirname, '..', 'public', 'sw.js'), 'utf8');
 ok(sw.includes("c.postMessage({ type: 'kronara-open', url: target.href })") && sw.includes("new URL(c.url).origin === target.origin") && sw.includes('return clients.openWindow(target.href)'), 'a tap asks the open dashboard to go there, or opens one'); }
ok(/ADD COLUMN IF NOT EXISTS push_reminders BOOLEAN DEFAULT TRUE/.test(srv) && route.includes("tab === 'reminders' ? 'COALESCE(a.push_reminders, TRUE) = TRUE'"), 'reminders follow their own switch');
ok(/const allowed = \[[^\]]*'push_reminders'/.test(srv) && srv.includes('COALESCE(push_reminders,TRUE) AS push_reminders') && pg.includes("row('push_reminders'"), 'the reminders switch can be read, saved and seen');
// The service worker: where a tap lands.
function sw(scope) {
  const ctx = { self: { registration: { scope }, addEventListener() {} }, caches: {}, clients: {}, URL };
  vm.runInNewContext(swSrc + '\nthis.openUrl = openUrl;', ctx);
  return ctx.openUrl;
}
const c = '0f8fad5b-d9cb-469f-a165-70867728950e';
ok(sw('https://dashboard.kronara.app/support/')({ category: 'chat', convo: c }) === 'https://dashboard.kronara.app/#teamchat?c=' + c, 'in the dashboard: that conversation');
ok(sw('https://support.kronara.app/')({ category: 'chat', convo: c }) === 'https://dashboard.kronara.app/#teamchat?c=' + c, 'from support.kronara.app: still the dashboard');
ok(sw('https://dashboard.kronara.app/support/')({ category: 'ticket' }) === 'https://dashboard.kronara.app/#tickets', 'tickets unchanged');
ok(swSrc.includes("'team-chat-' + d.convo"), 'one notification per conversation, not mixed with tickets');
// Team board and Ideas (2026-12-30): a tap opens that page; anything else is ignored.
ok(sw('https://dashboard.kronara.app/support/')({ category: 'chat', tab: 'teamboard' }) === 'https://dashboard.kronara.app/#teamboard', 'team board push opens the team board');
ok(sw('https://support.kronara.app/')({ category: 'chat', tab: 'ideas' }) === 'https://dashboard.kronara.app/#ideas', 'idea push opens Ideas, from support.kronara.app too');
ok(sw('https://dashboard.kronara.app/support/')({ category: 'chat', tab: 'billing', convo: c }) === 'https://dashboard.kronara.app/#teamchat?c=' + c, 'an unknown tab falls back to Team chat');
ok(sw('https://dashboard.kronara.app/support/')({ category: 'chat', tab: 'reminders' }) === 'https://dashboard.kronara.app/#reminders', 'a reminder opens Reminders');
ok(/const tab = \['teamboard', 'ideas', 'reminders'\]\.includes/.test(srv) && srv.includes("category: 'chat', convo, tab"), 'the route passes only known tabs on');
console.log(fails ? `team-chat-push: ${fails} of ${n} FAILED` : `team-chat-push: all ${n} passed`);
process.exit(fails ? 1 : 0);
