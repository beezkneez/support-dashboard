'use strict';
// Kicket support (2026-12-31): its own inbox + live chat + Online switch.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const k = require('../lib/kicketSupport');

const now = Date.now();
assert.ok(k.isOnline({ status: 'online', last_seen: new Date(now - 30000) }, now), 'online and checked in');
assert.ok(!k.isOnline({ status: 'online', last_seen: new Date(now - (k.PRESENCE_SEC + 5) * 1000) }, now), 'page closed drops off');
assert.ok(!k.isOnline({ status: 'away', last_seen: new Date(now) }, now), 'away is not taking chats');

assert.ok(k.canUseKicket(null), 'admins');
assert.ok(k.canUseKicket('tickets,kicket'), 'given the page');
assert.ok(!k.canUseKicket('tickets,livechat'), 'Kronara Live chat alone does not open Kicket');

assert.deepStrictEqual(k.cleanOrganizer({ id: '7', email: ' A@B.co ', name: '' }), { id: 7, email: 'a@b.co', name: 'a' });
assert.strictEqual(k.cleanOrganizer({ id: 0, email: 'a@b.co' }), null);
assert.strictEqual(k.cleanOrganizer({ id: 3, email: 'nope' }), null);

const key = 'x'.repeat(32);
assert.ok(k.keyOk(key, key));
assert.ok(!k.keyOk('y'.repeat(32), key));
assert.ok(!k.keyOk('', ''), 'no key configured = refused');
assert.ok(!k.keyOk('short', 'short'), 'too short a key is refused');

assert.strictEqual(k.tabOf({ status: 'closed' }, now), 'closed');
assert.strictEqual(k.tabOf({ status: 'open', user_seen_at: new Date(now - 60000) }, now), 'live');
assert.strictEqual(k.tabOf({ status: 'open', user_seen_at: new Date(now - (k.LIVE_MIN + 1) * 60000) }, now), 'open');
assert.strictEqual(k.tabOf({ status: 'open', user_seen_at: new Date(now), live_ended_at: new Date() }, now), 'open');
assert.strictEqual(k.cleanTab('nope'), 'live');
assert.strictEqual(k.firstName('Jud Beasley'), 'Jud');

// Who you're talking with: only clean details reach the card.
const prof = k.cleanProfile({ business: ' Pawn Shop Live ', phone: '780-555-0101', site: 'https://kicket.kronara.app', page: 'javascript:alert(1)',
  website: 'http://nope.ca', instagram: '@pawn.shop', events: '4', upcoming: 2, ticketsSold: -3, grossCents: 12345,
  nextEvents: [{ title: 'NYE', when: 'Dec 31', sold: 40 }, { title: '' }], extra: 'dropped' });
assert.deepStrictEqual(prof, { business: 'Pawn Shop Live', phone: '780-555-0101', instagram: 'pawn.shop', site: 'https://kicket.kronara.app',
  events: 4, upcoming: 2, grossCents: 12345, nextEvents: [{ title: 'NYE', when: 'Dec 31', sold: 40 }] });
assert.deepStrictEqual(k.cleanProfile({ phone: 'call me' }), {}, 'a phone that is not a phone is left out');
assert.deepStrictEqual(k.cleanProfile(null), {});

// Website visitors: name, email and phone first.
assert.deepStrictEqual(k.cleanVisitor({ name: ' Sam  Lee ', email: 'Sam@X.ca', phone: '(780) 555-0101' }), { ok: true, name: 'Sam Lee', email: 'sam@x.ca', phone: '(780) 555-0101' });
assert.strictEqual(k.cleanVisitor({ email: 'a@b.co', phone: '7805550101' }).ok, false, 'needs a name');
assert.strictEqual(k.cleanVisitor({ name: 'A', email: 'nope', phone: '7805550101' }).ok, false, 'needs an email');
assert.strictEqual(k.cleanVisitor({ name: 'A', email: 'a@b.co', phone: '123' }).ok, false, 'needs a real phone');
assert.strictEqual(k.cleanVisitor({ name: 'A', email: 'a@b.co', phone: '-----------' }).ok, false, 'digits, not dashes');

// Names: the dashboard's Kicket name, then the Kronara support one, then the rest; never a bare email.
const jud = { email: 'judbeasley@gmail.com', name: 'judbeasley', chat_name: '' };
assert.strictEqual(k.pickName(jud, { kicket_name: 'Jud from Kicket', support_name: 'Jud' }, 'kicket'), 'Jud from Kicket');
assert.strictEqual(k.pickName(jud, { kicket_name: '', support_name: 'Jud' }, 'kicket'), 'Jud');
assert.strictEqual(k.pickName(jud, { kicket_name: 'Jud from Kicket', support_name: 'Jud B' }, 'kronara'), 'Jud B', 'Kronara side ignores the Kicket name');
assert.strictEqual(k.pickName(jud, { name: 'Jud Beasley' }, 'kicket'), 'Jud Beasley', 'profile name beats the account name');
assert.strictEqual(k.pickName({ email: 'sam@kronara.app' }, null, 'kicket'), 'sam');
assert.strictEqual(k.pickName(null, null, 'kicket'), 'Kicket support');

// Photo ids hide the email and match the dashboard's.
assert.strictEqual(k.photoId('A@B.co'), require('crypto').createHash('sha256').update('a@b.co').digest('hex').slice(0, 16));

// Rate limit.
const lim = k.limiter(2, 1000);
assert.ok(lim('ip', 1) && lim('ip', 2) && !lim('ip', 3) && lim('ip', 1002), 'two per second, then free again');

// Emails: visitors are sent back to the kicket.app chat, organizers to Help & chat.
assert.ok(/Reply in the chat/.test(k.emailHtml({ kind: 'visitor', name: 'Sam', reply_url: 'https://kicket.app/?chat=open' }, [{ sender_name: 'Jud', body: '<b>hi</b>' }])));
assert.ok(/&lt;b&gt;hi/.test(k.emailHtml({ kind: 'organizer', name: 'Sam' }, [{ sender_name: 'Jud', body: '<b>hi</b>' }])), 'escaped');
assert.ok(/Help &amp; chat/.test(k.emailHtml({ kind: 'organizer', name: 'Sam' }, [{ body: 'x' }])));

// Routes it adds, with no Kicket database set: hooks refuse a bad key, the page says "not connected".
const routes = [];
const fakeApp = { get: (p) => routes.push('GET ' + p), post: (p) => routes.push('POST ' + p) };
delete process.env.KICKET_DATABASE_URL;
const realSetInterval = global.setInterval; global.setInterval = () => 0;
k.register(fakeApp, { pool: {}, requireAdmin: () => {}, sendMail: async () => true, sendPush: async () => {}, pushReady: () => false, fromAddress: () => undefined });
global.setInterval = realSetInterval;
for (const r of ['POST /api/hooks/kicketStatus', 'POST /api/hooks/kicketThread', 'POST /api/hooks/kicketSend',
                 'GET /api/kicket', 'POST /api/kicket/presence', 'GET /api/kicket/:id', 'POST /api/kicket/:id/reply',
                 'POST /api/kicket/:id/close', 'POST /api/kicket/:id/reopen',
                 'POST /api/hooks/kicketVisitorStart', 'POST /api/hooks/kicketVisitorThread', 'POST /api/hooks/kicketVisitorSend',
                 'GET /kicket/agent-photo/:id']) assert.ok(routes.includes(r), r);

// Hooks sit under /api/hooks/ so the public path for studio hooks covers them.
assert.ok(routes.filter(r => r.includes('hooks')).every(r => r.startsWith('POST /api/hooks/kicket')));

// The page, menu, alert switch, and server wiring.
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
assert.ok(/data-page="kicket"/.test(html), 'menu item');
assert.ok(/id="pageKicket"/.test(html), 'page');
assert.ok(/kkSetStatus_\('online'\)/.test(html), 'its own Online switch');
assert.ok(/push_kicket/.test(html), 'alert switch');
assert.ok(/function kkWho_\(c\)/.test(html) && /kkWho_\(c\) \+/.test(html), 'who-you\'re-talking-with card');
assert.ok(/My profile → Support chats/.test(html), 'points to where names and photos are set');
const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
assert.ok(/require\('\.\/lib\/kicketSupport'\)\.register/.test(server), 'registered');
assert.ok(server.indexOf("require('./lib/kicketSupport')") < server.lastIndexOf("app.get('*'"), 'before the page fallback');
assert.ok(/'push_kicket'/.test(server), 'pref saves');
console.log('kicket-support: ok');
