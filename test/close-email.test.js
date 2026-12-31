'use strict';
// "Here's a copy of your conversation" when support closes a chat or ticket (2026-12-31).
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const ce = require('../lib/closeEmail');

const t0 = '2026-12-31T17:00:00Z', t1 = '2026-12-31T17:05:00Z', t2 = '2026-12-31T18:00:00Z';
const talk = [{ mine: true, at: t0 }, { agent: true, at: t1 }];
assert.ok(ce.shouldSend('a@b.co', talk, null), 'answered, real email, never sent');
assert.ok(!ce.shouldSend('guest:abc', talk, null), 'a guest with no email gets nothing');
assert.ok(!ce.shouldSend('a@b.co', [{ mine: true, at: t0 }], null), 'nobody answered: nothing');
assert.ok(!ce.shouldSend('a@b.co', talk, t2), 'already sent and nothing new');
assert.ok(ce.shouldSend('a@b.co', talk.concat([{ mine: true, at: '2026-12-31T19:00:00Z' }]), t2), 'something new since: send again');

assert.strictEqual(ce.when('2026-12-31T18:00:00Z'), ce.when(new Date('2026-12-31T18:00:00Z')));
assert.ok(/12:00/.test(ce.when('2026-12-31T18:00:00Z')) && /12:00/.test(ce.when('2027-07-01T18:00:00Z')) && /MT$/.test(ce.when(t0)), 'Alberta is UTC-6 all year: 18:00 UTC = noon, winter and summer');

const html = ce.transcriptHtml({ brand: 'Kicket support', name: 'Sam Lee', link: 'https://kicket.app/?chat=open', linkText: 'Chat with us again', footer: 'Any time.',
  msgs: [{ mine: true, body: '<script>x</script>', at: t0 }, { who: 'Jud', body: 'Hi Sam', at: t1 }, { who: 'Jud', body: '   ' }] });
assert.ok(/Hi Sam,/.test(html), 'first name');
assert.ok(/&lt;script&gt;/.test(html) && !/<script>/.test(html), 'escaped');
assert.ok(/<b style="color:#111;">You<\/b>/.test(html) && /<b style="color:#111;">Jud<\/b>/.test(html), 'who said what');
assert.strictEqual((html.match(/white-space:pre-wrap/g) || []).length, 2, 'empty messages left out');
assert.ok(/Chat with us again/.test(html) && /kicket\.app\/\?chat=open/.test(html));
assert.ok(!/#6366f1|blue/i.test(html), 'Kronara colours: no blue');

// Wired in: Kicket close, Kronara resolve/close (ours only), and the notices.
const k = fs.readFileSync(path.join(__dirname, '..', 'lib', 'kicketSupport.js'), 'utf8');
assert.ok(/emailed = await sendCopy\(c\)/.test(k), 'Kicket close sends the copy');
const s = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
assert.ok(/if \(before && done\(status\) && !done\(before\.status\)\) emailed = await sendTicketCopy\(id\)/.test(s), 'only on the change to resolved/closed');
assert.ok(/t\.destination && t\.destination !== 'kronara'\) \|\| t\.forwarded_at/.test(s), 'a studio\'s own customer is never emailed by us');
const h = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
assert.ok(/They were emailed a copy of the conversation/.test(h) && /emailed a copy of the conversation\. ' : ''\)/.test(h), 'support is told');
// Kicket emails carry the Kicket logo (a PNG this desk serves); Kronara keeps its name.
const ks = require('../lib/kicketSupport');
assert.ok(fs.existsSync(path.join(__dirname, '..', 'public', 'kicket-email-logo.png')), 'the logo file ships');
assert.ok(/^https:\/\/.+\/kicket-email-logo\.png$/.test(ks.KICKET_LOGO.src), 'logo is an https link');
const kk = ce.transcriptHtml({ brand: 'Kicket support', logo: ks.KICKET_LOGO, name: 'Sam', msgs: [{ agent: true, who: 'Jud', body: 'Hi', at: new Date() }] });
assert.ok(kk.includes('<img src="' + ks.KICKET_LOGO.src + '"') && kk.includes('alt="Kicket"'), 'Kicket copy shows the logo');
assert.ok(ks.emailHtml({ name: 'Sam', kind: 'visitor' }, [{ sender_name: 'Jud', body: 'Hi' }]).includes('kicket-email-logo.png'), 'Kicket reply email shows the logo');
const kr = ce.transcriptHtml({ brand: 'Kronara support', name: 'Sam', msgs: [] });
assert.ok(!kr.includes('<img') && kr.includes('>Kronara support</div>'), 'Kronara copy keeps its name, no Kicket logo');
assert.ok(!ce.headerHtml({ brand: 'X', logo: { src: 'javascript:alert(1)' } }).includes('<img'), 'only an https logo');
console.log('close-email: ok');
