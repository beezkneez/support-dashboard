// ✨ Reply for me in the Inbox and Live chat (Jud, 2026-12-24).
const fs = require('fs'), path = require('path');
const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
let n = 0, fails = 0; const ok = (c, l) => { n++; if (!c) { fails++; console.log('  FAIL  ' + l); } };
ok(srv.includes("app.post('/api/tickets/:id/draft', requireAdmin") && srv.includes("app.post('/api/livechat/:id/draft', requireAdmin"), 'both routes, admin only');
const d = srv.slice(srv.indexOf('async function draftReply('), srv.indexOf("app.post('/api/tickets/:id/draft'"));
ok(d.includes("'/api/hooks/supportDraft'") && d.includes("'X-API-Key': t.app_api_key"), "asks the ticket's own studio, with the app key");
ok(!/INSERT INTO|UPDATE tickets|webpush|sendEmail/.test(d), 'never stores or sends anything');
ok(d.includes('ctl.abort()'), 'gives up after a wait instead of hanging');
ok(pg.includes("draftReply_('${t.id}','replyBody','tickets',this)") && pg.includes("\\'lcReply\\',\\'livechat\\'"), 'button in the Inbox and in Live chat');
ok(pg.includes("box.value = r.draft") && !/draftReply_[\s\S]{0,600}sendReply\(/.test(pg.slice(pg.indexOf('async function draftReply_'), pg.indexOf('async function draftReply_') + 700)), 'fills the reply box; you press Send yourself');
console.log(fails ? `reply-for-me: ${fails} of ${n} FAILED` : `reply-for-me: all ${n} passed`);
process.exit(fails ? 1 : 0);
