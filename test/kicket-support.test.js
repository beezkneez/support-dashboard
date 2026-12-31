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

// Routes it adds, with no Kicket database set: hooks refuse a bad key, the page says "not connected".
const routes = [];
const fakeApp = { get: (p) => routes.push('GET ' + p), post: (p) => routes.push('POST ' + p) };
delete process.env.KICKET_DATABASE_URL;
const realSetInterval = global.setInterval; global.setInterval = () => 0;
k.register(fakeApp, { pool: {}, requireAdmin: () => {}, sendMail: async () => true, sendPush: async () => {}, pushReady: () => false, fromAddress: () => undefined });
global.setInterval = realSetInterval;
for (const r of ['POST /api/hooks/kicketStatus', 'POST /api/hooks/kicketThread', 'POST /api/hooks/kicketSend',
                 'GET /api/kicket', 'POST /api/kicket/presence', 'GET /api/kicket/:id', 'POST /api/kicket/:id/reply',
                 'POST /api/kicket/:id/close', 'POST /api/kicket/:id/reopen']) assert.ok(routes.includes(r), r);

// Hooks sit under /api/hooks/ so the public path for studio hooks covers them.
assert.ok(routes.filter(r => r.includes('hooks')).every(r => r.startsWith('POST /api/hooks/kicket')));

// The page, menu, alert switch, and server wiring.
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
assert.ok(/data-page="kicket"/.test(html), 'menu item');
assert.ok(/id="pageKicket"/.test(html), 'page');
assert.ok(/kkSetStatus_\('online'\)/.test(html), 'its own Online switch');
assert.ok(/push_kicket/.test(html), 'alert switch');
const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
assert.ok(/require\('\.\/lib\/kicketSupport'\)\.register/.test(server), 'registered');
assert.ok(server.indexOf("require('./lib/kicketSupport')") < server.lastIndexOf("app.get('*'"), 'before the page fallback');
assert.ok(/'push_kicket'/.test(server), 'pref saves');
console.log('kicket-support: ok');
