// Inbox alert switches + studios sending tickets up (Jud 2026-12-29):
// "turn all inbox notifications off but then leave only notify me of
// assignments" and "can a business pass a ticket to support from their inbox?"
const fs = require('fs'), path = require('path');
const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const ia = require('../lib/inboxAlerts');
let n = 0, fails = 0; const ok = (c, l) => { n++; if (!c) { fails++; console.log('  FAIL  ' + l); } };

// The rule itself
ok(ia.pushPrefSql('ticket').includes('push_new_ticket') && ia.pushPrefSql('ticket').includes('push_inbox_off'), 'new tickets: own switch + master');
ok(ia.pushPrefSql('reply').includes('push_user_reply') && ia.pushPrefSql('reply').includes('push_inbox_off'), 'replies: own switch + master');
ok(ia.pushPrefSql('feature_request').includes('push_new_feature_request') && ia.pushPrefSql('feature_request').includes('push_inbox_off'), 'feature requests: own switch + master');
ok(!ia.pushPrefSql('uptime').includes('push_inbox_off') && !ia.pushPrefSql('kora').includes('push_inbox_off'), 'uptime and Kora health are not the Inbox');
ok(ia.pushPrefSql(null) === 'TRUE', 'the test push goes to everyone');
ok(ia.wantsInboxEmail(null) === true, 'an address that is not a person here still gets the email');
ok(ia.wantsInboxEmail({ email_new_ticket: true, push_inbox_off: false }) === true, 'switches on: email');
ok(ia.wantsInboxEmail({ email_new_ticket: false, push_inbox_off: false }) === false, 'Email me as well off: no email');
ok(ia.wantsInboxEmail({ email_new_ticket: true, push_inbox_off: true }) === false, 'All inbox alerts off: no email');

// Server wiring
ok(/ADD COLUMN IF NOT EXISTS push_inbox_off BOOLEAN DEFAULT FALSE/.test(srv) && /ADD COLUMN IF NOT EXISTS email_assigned BOOLEAN DEFAULT FALSE/.test(srv), 'new switches, off by default');
const pta = srv.slice(srv.indexOf('async function pushToAdmins('), srv.indexOf('async function sendPush('));
ok(pta.includes("inboxAlerts.pushPrefSql(category, 'a')") && pta.includes('WHERE ${prefOk}'), 'pushToAdmins uses the shared rule');
const plc = srv.slice(srv.indexOf('async function pushLiveChatMessage('), srv.indexOf('async function pushLiveChatMessage(') + 1500);
ok(plc.includes("inboxAlerts.pushPrefSql('reply', 'a')"), 'live chat messages follow the reply switch and the master');
ok(!/sendMail\(\{\s*to: process\.env\.ADMIN_EMAIL/.test(srv), 'every Inbox email to ADMIN_EMAIL goes through the switch check');
ok((srv.match(/sendInboxMail\(\{\s*to: process\.env\.ADMIN_EMAIL/g) || []).length >= 8, 'eight Inbox emails honour the switches');
const pta2 = srv.slice(srv.indexOf('async function pushToAdmin('), srv.indexOf('async function pushToAdmin(') + 600);
ok(!pta2.includes('push_inbox_off'), 'passed to me ignores the master switch');
ok(srv.includes('emailAssignee(to, by, t, note)') && srv.includes('COALESCE(email_assigned, FALSE) AS wants'), 'optional email when a ticket is passed to you');
ok(srv.includes("'push_new_feature_request', 'push_inbox_off', 'email_assigned'"), 'new switches can be saved');
ok(srv.includes('COALESCE(push_inbox_off,FALSE) AS push_inbox_off') && srv.includes('COALESCE(push_new_feature_request,TRUE) AS push_new_feature_request'), 'new switches can be read');

// Studios sending a ticket up
const esc = srv.slice(srv.indexOf("app.post('/api/hooks/escalate'"), srv.indexOf('// ── A studio has not answered'));
ok(esc.includes('requireApiKey'), 'only a studio with its API key can send one up');
ok(esc.includes('alreadySent: true'), 'sending twice is a no-op');
ok(esc.includes("destination='kronara'") && esc.includes('escalated_at=NOW()'), 'a ticket we already have moves into our queue');
ok(esc.includes("'note'") && esc.includes("'user'"), 'existing ticket gets the conversation as a note; a new one starts with it');
ok(esc.includes("pushToAdmins('⬆ From '") && esc.includes("'ticket'"), 'it pushes as a new ticket (switches apply)');
ok(/ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ/.test(srv), 'tickets remember they were sent up');
const e = ia.cleanEscalation({ externalId: 42, escalatedByName: 'Sam', escalatedByEmail: 'SAM@X.CO', note: 'Bug?', customerName: 'Ann', customerEmail: 'ann@y.co',
  subject: 'Card fails', source: 'gmail', spawnName: 'Studio One', messages: [{ from: 'Ann', at: '2026-12-29', body: 'My card fails' }, { from: 'x', body: '' }] });
ok(e.externalId === '42' && e.escalatedByEmail === 'sam@x.co' && e.messages.length === 1 && e.source === 'gmail', 'what a studio sends is cleaned');
ok(ia.cleanEscalation({ source: 'nope' }).source === 'ticket', 'unknown source reads as a ticket');
const txt = ia.escalationText(e);
ok(txt.includes('Sam at Studio One sent this up from their email inbox') && txt.includes('Bug?') && txt.includes('Ann <ann@y.co>') && txt.includes('My card fails'), 'the ticket text says who, why, the customer and the conversation');

// Page
ok(pg.includes('id="inboxOffSw"') && pg.includes('role="switch"') && pg.includes('saveInboxOff_('), 'All inbox alerts off is a switch at the top');
ok(pg.includes("inboxRow('push_new_ticket'") && pg.includes("inboxRow('push_user_reply'") && pg.includes("inboxRow('email_new_ticket'"), 'the rows it covers grey out');
ok(pg.includes("row('push_assigned'") && !pg.includes("inboxRow('push_assigned'"), 'passed to me stays usable');
ok(pg.includes("canSee('requests') ? inboxRow('push_new_feature_request'"), 'feature request switch for people with Requests');
ok(pg.includes("optRow('email_assigned'"), 'email on assignment switch');
ok(pg.includes('⬆ From ${esc(t.spawn_name || t.spawn ||') && pg.includes('class="esc-panel"'), 'Inbox row and ticket show it came from the studio staff');

console.log(fails ? `inbox-alerts: ${fails} of ${n} FAILED` : `inbox-alerts: all ${n} passed`);
process.exit(fails ? 1 : 0);
