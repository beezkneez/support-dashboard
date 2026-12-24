// Passing a ticket to a teammate (Jud, 2026-12-24): "tag Jo so he deals with
// it, and he gets a notification that I assigned him".
const fs = require('fs'), path = require('path');
const srv = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
const pg = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
let n = 0, fails = 0; const ok = (c, l) => { n++; if (!c) { fails++; console.log('  FAIL  ' + l); } };
ok(/ADD COLUMN IF NOT EXISTS assigned_admin_id INTEGER/.test(srv) && /ADD COLUMN IF NOT EXISTS push_assigned BOOLEAN DEFAULT TRUE/.test(srv), 'tickets remember who has them; each person has an on/off for the push');
const asg = srv.slice(srv.indexOf("app.post('/api/tickets/:id/assign'"), srv.indexOf('async function pushToAdmin('));
ok(asg.includes('(await ticketAssignees(t)).find(p => p.id === to)'), 'only someone who can open that ticket (Inbox + that business) can be given it');
ok(asg.includes("if (to !== req.admin.id) pushToAdmin(to,") && asg.includes("'assigned'"), 'the person gets a push, not yourself');
ok(asg.includes('INSERT INTO ticket_notes') && asg.includes("' passed this to '"), 'a note on the ticket says who passed it');
ok(/COALESCE\(a\.\$\{col\}, TRUE\) = TRUE/.test(srv.slice(srv.indexOf('async function pushToAdmin('))), 'the push respects their switch');
ok(srv.includes("'push_assigned', 'email_new_ticket'") && srv.includes('COALESCE(push_assigned,TRUE) AS push_assigned'), 'the switch can be read and saved');
ok(srv.includes("if (req.query.assigned === 'me')"), 'Inbox can list what was passed to me');
ok(pg.includes('<option value="assigned_me">Passed to me</option>') && pg.includes("params.set('assigned', 'me')"), 'Passed to me filter');
ok(pg.includes('id="assignSelect"') && pg.includes('loadAssignees_(t.id, t.assigned_admin_id || null)'), 'ticket page has the Assign to picker');
ok(pg.includes("row('push_assigned'"), 'My phone alerts has the switch');
ok(pg.includes('👤 ${esc(t.assigned_name)}'), 'Inbox rows show who has it');
console.log(fails ? `ticket-assign: ${fails} of ${n} FAILED` : `ticket-assign: all ${n} passed`);
process.exit(fails ? 1 : 0);
