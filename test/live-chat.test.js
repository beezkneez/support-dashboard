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

// 2026-12-16: your name in chats, ending tells them, and their screen.
ok(/ADD COLUMN IF NOT EXISTS chat_name TEXT/.test(srv) && /app\.post\('\/api\/livechat\/name', requireAdmin/.test(srv), 'support people set their name in chats');
ok(/const sender = await chatNameOf\(admin\);/.test(srv) && /senderName: sender,/.test(srv), 'replies (Inbox and Live chat) carry that name');
ok(/app\.post\('\/api\/tickets\/:id\/reply', requireAdmin, \(req, res\) => adminReply\(req, res\)\)/.test(srv), 'Inbox reply still goes through the same reply');
ok(/if \(r\.rowCount > 0\) await postAdminMessage\(req\.params\.id, req\.admin, LIVE_END_TEXT, \[\]\)/.test(srv) && /This chat has ended\./.test(srv), 'ending a chat tells them, once');
ok(/app\.post\('\/api\/hooks\/ticketScreenShare', requireApiKey/.test(srv), 'studio apps say when a screen is shared');
ok(/app\.post\('\/api\/livechat\/:id\/screen\/:action', requireAdmin/.test(srv) && /\{ watch: 'ssWatch', point: 'ssPoint', stop: 'ssStop', ask: 'ssAsk', rtc: 'ssRtc', ice: 'ssIce' \}/.test(srv), 'watch, point, stop and ask go to the studio app');
ok(srv.indexOf("app.use('/api/livechat/:id', scopeGuard") < srv.indexOf("app.post('/api/livechat/:id/screen/:action'"), 'studio limit applies to screens too');
ok(/id="lcNameInput"/.test(html) && /function lcWatch_\(/.test(html) && /useVirtualDom: false/.test(html), 'page: name box and live screen viewer');
ok(fs.existsSync(path.join(__dirname, '..', 'public', 'vendor', 'screen-view.min.js')), 'viewer library is served (not named rrweb, ad blockers block that)');

// 🎙 Talk (2026-12-23)
const sv = fs.readFileSync(path.join(__dirname, '..', 'public', 'vendor', 'screen-voice.js'), 'utf8');
ok(/window\.ScreenVoice = /.test(sv), 'Talk module vendored');
ok(srv.includes('rtcAfter: req.body && req.body.rtcAfter, msgs: req.body && req.body.msgs'), 'call messages passed to the studio app');
{ const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  ok(pg.includes('rtcAfter: LV.rtcLast') && pg.includes('<span id="lcVVoice"></span>'), 'viewer has Talk and picks up call messages');
  ok(pg.includes('LV.voice.close()'), 'call ends with the share'); }
{ const pg2 = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  ok(pg2.includes('Request screen share + voice') && /LV\.autoTalk && !LV\.autoCalled/.test(pg2), 'one tap asks for screen + voice and rings once the screen is up'); }
{ const pg3 = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const ar = fs.readFileSync(path.join(__dirname, '..', 'public', 'vendor', 'auto-refresh.js'), 'utf8'); new Function(ar);
  ok(/app\.get\('\/__build'/.test(srv) && srv.indexOf("app.get('/__build'") < srv.indexOf('app.use(express.static'), 'build id route');
  ok(/const REFRESH = \{ dashboard: .*tickets: .*requests: /.test(pg3) && pg3.includes("buildUrl: BASE + '/__build'"), 'overview, Inbox and Requests refresh themselves; new versions switch over'); }
ok(/frameType !== 'nested'/.test(fs.readFileSync(path.join(__dirname, '..', 'public', 'sw.js'), 'utf8')), 'a notification click never sends the support frame inside the dashboard to the dashboard');
{ const pg4 = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  ok(pg4.includes("handleShotInput(event,\\'lcReply\\')") && pg4.includes("{ body, imageUrls: shots }") && pg4.includes("clearShots('lcReply')"), 'live chat replies can carry screenshots (2026-12-24)');
  ok(pg4.includes('id="lcVPop"') && pg4.includes("'?lcpop=' + encodeURIComponent(LV.chat)") && /LV_POPOUT && LV_POPOUT\.share\) \{ document\.title = 'Their screen'; lcWatch_/.test(pg4), 'their screen pops out into its own window'); }
console.log(fails ? `live-chat: ${fails} of ${n} FAILED` : `live-chat: all ${n} passed`);
process.exit(fails ? 1 : 0);
