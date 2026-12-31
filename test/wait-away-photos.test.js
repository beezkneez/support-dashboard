// Kicket: a note when nobody has answered yet, and "away" when the Kicket page
// is left alone. Kronara replies carry the support person's photo (Jud 2026-12-31).
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const ks = require('../lib/kicketSupport');
const read = (f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8');

assert.strictEqual(ks.WAIT_NOTE_MIN, 5);
assert.strictEqual(ks.IDLE_MIN, 10);
const v = ks.waitNoteText({ kind: 'visitor', email: 'sam@example.com' });
assert.ok(/Sorry for the wait/.test(v) && v.includes('sam@example.com') && /you can close this/.test(v), 'visitor note says they will be emailed');
const o = ks.waitNoteText({ kind: 'organizer', email: 'org@example.com' });
assert.ok(/reply right here/.test(o) && o.includes('org@example.com'), 'organizer note');
assert.ok(!/ at /.test(ks.waitNoteText({ kind: 'visitor', email: '' })), 'no address, no "at"');

const k = read('lib/kicketSupport.js');
assert.ok(/sender_type, sender_name, sender_email, body\) VALUES \(\$1,'system','Kicket','',\$2\)/.test(k), 'the note is a system line (not emailed, not an answer)');
assert.ok(/NOT EXISTS \(SELECT 1 FROM kicket_messages s WHERE s\.conv_id=c\.id AND s\.sender_type='system' AND s\.created_at > lm\.created_at\)/.test(k), 'once per wait');
assert.ok(/const idle = req\.query\.idle === '1';/.test(k) && /idle \? `SELECT status FROM kicket_presence/.test(k), 'an idle check-in does not keep someone online');

const h = read('public/index.html');
assert.ok(/\(idle \? '&idle=1' : ''\)/.test(h), 'the page says when it is idle');
assert.ok(/Showing as away\./.test(h), 'support is told they show as away');
assert.ok(/document\.addEventListener\('visibilitychange'/.test(h), 'coming back to the tab counts');

const s = read('server.js');
assert.ok(/const senderPhoto = await supportPhotoUrl\(admin\.email\)/.test(s) && /senderEmail: admin\.email \|\| '',\s*senderPhoto/.test(s), 'replies carry the photo link');
assert.ok(/app\.get\('\/agent-photo\/:id'/.test(s) && /WHERE photo <> ''/.test(s), 'profile photos are served (profile photo, not the Kicket one)');
assert.ok(s.indexOf("app.get('/agent-photo/:id'") < s.indexOf("app.get('*', (req"), 'before the page fallback');
console.log('wait-away-photos: ok');
