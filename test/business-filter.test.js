// Inbox filter by business (Jud, 2026-12-29): "filter by staging or aradia or
// demo" — the App filter only listed Kronara Build and Aradia Time.
const fs = require('fs'), path = require('path');
const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
let n = 0, fails = 0; const ok = (c, l) => { n++; if (!c) { fails++; console.log('  FAIL  ' + l); } };
const list = srv.indexOf("app.get('/api/tickets/businesses'"), one = srv.indexOf("app.get('/api/tickets/:id'");
ok(list > 0 && list < one, 'businesses route exists and comes before /api/tickets/:id');
const biz = srv.slice(list, srv.indexOf("app.get('/api/tickets',"));
ok(biz.includes('bridgeScope(req)'), 'a teammate limited to some businesses only sees those');
ok(srv.includes("if (business && business !== 'all')") && srv.includes('${TICKET_BUSINESS_SQL}=$${idx++}'), 'ticket list filters by business');
ok(pg.includes('id="filterBusiness"') && pg.includes("params.set('business', business)"), 'Inbox has the Business dropdown and sends it');
ok(pg.includes('loadBusinesses_();') && pg.includes("biz.value = 'all'"), 'dropdown is filled, and reset by the stat tiles');
// Staging, Aradia and the demos all send the same spawn slug (copied DB), so the
// key must be the spawn's own URL host, or everything collapses into one entry.
const keyDef = (srv.match(/const TICKET_BUSINESS_SQL = `([^`]*)`/) || [])[1] || '';
ok(keyDef.startsWith("COALESCE(${HOST_SQL('t.callback_url')}"), 'businesses are told apart by their own URL, not the shared slug');
ok(biz.includes('ORDER BY t.created_at DESC'), 'a business is named by its latest name');
console.log(fails ? `business-filter: ${fails} of ${n} FAILED` : `business-filter: all ${n} passed`);
process.exit(fails ? 1 : 0);
