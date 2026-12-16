// Live chat with Kronara support (2026-12-16): who counts as online, and that
// the page, hooks and push are wired up.
'use strict';
const fs = require('fs');
const path = require('path');
const { isOnline, canTakeChats, cleanStatus, PRESENCE_SEC } = require('../lib/liveChat');
let fails = 0, n = 0;
const ok = (c, m) => { n++; if (!c) { fails++; console.log('  FAIL  ' + m); } };
const now = Date.parse('2026-12-16T18:00:00Z');
const ago = (s) => new Date(now - s * 1000);

ok(isOnline({ status: 'online', last_seen: ago(10) }, now, ''), 'online and checked in 10s ago');
ok(!isOnline({ status: 'online', last_seen: ago(PRESENCE_SEC + 5) }, now, ''), 'page closed (no check-in): not online');
ok(!isOnline({ status: 'away', last_seen: ago(5) }, now, ''), 'away is not online');
ok(!isOnline({ status: 'offline', last_seen: ago(5) }, now, ''), 'offline is not online');
ok(isOnline({ status: 'online', last_seen: ago(5), dashboard_hosts: 'aradia.app,x.app' }, now, 'aradia.app'), 'limited to this studio: online');
ok(!isOnline({ status: 'online', last_seen: ago(5), dashboard_hosts: 'x.app' }, now, 'aradia.app'), 'limited to other studios: not for this one');
ok(canTakeChats(null), 'admins (no page list) take chats');
ok(canTakeChats('tickets,livechat'), 'staff with the Live chat page take chats');
ok(!canTakeChats('tickets,requests'), 'staff without the Live chat page do not');
ok(cleanStatus('Online') === 'online' && cleanStatus('nope') === null, 'status is cleaned');

const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
ok(/app\.post\('\/api\/hooks\/liveChatStatus', requireApiKey/.test(srv), 'studio apps can ask who is online');
ok(/UPDATE tickets SET live_at=NOW\(\)/.test(srv), 'a Kora chat for us becomes a live chat');
ok(srv.indexOf("app.use('/api/livechat/:id', scopeGuard") < srv.indexOf("app.post('/api/livechat/:id/reply'"), 'studio limit runs before a live chat reply');
ok(/pushLiveChatMessage\(ticket\.rows\[0\]/.test(srv), 'staff writing again in a live chat buzzes support');
ok(/ticket: \['tickets', 'livechat'\]/.test(srv), 'Live chat page alone still gets new-chat pushes');
ok(/id="pageLiveChat"/.test(html) && /data-page="livechat"/.test(html), 'Live chat page and menu item');
ok(/setLiveStatus_\('online'\)/.test(html) && /setLiveStatus_\('away'\)/.test(html) && /setLiveStatus_\('offline'\)/.test(html), 'Online / Away / Offline');
ok(/canSee\('livechat'\)\) loadLiveChats_\(\); \}, 30000\)/.test(html), 'check-in every 30s from any page');

console.log(fails ? `live-chat: ${fails} of ${n} FAILED` : `live-chat: all ${n} passed`);
process.exit(fails ? 1 : 0);
