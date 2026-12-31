// Kronara look (Jud 2026-12-31): the support app uses the Kronara Gold
// light/dark pair, with a Light / Dark / System choice, and no blue or
// purple anywhere (the old indigo SupportHub palette is gone).
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; console.log('  ok    ' + m); };

const blueish = [];
for (const f of ['index.html', 'privacy.html', 'terms.html', 'data-deletion.html', 'manifest.json', 'icon-192.svg', 'icon-512.svg']) {
  const s = pub(f);
  for (const m of s.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
    let h = m[1]; if (h.length === 3) h = h.split('').map((c) => c + c).join('');
    const r = parseInt(h.slice(0, 2), 16), g = parseInt(h.slice(2, 4), 16), b = parseInt(h.slice(4), 16);
    if (b > r + 20 && b >= g - 5) blueish.push(f + ' #' + m[1]);
  }
  for (const m of s.matchAll(/rgba?\((\d+),\s*(\d+),\s*(\d+)/g)) {
    const [r, g, b] = [+m[1], +m[2], +m[3]];
    if (b > r + 20 && b >= g - 5) blueish.push(f + ' ' + m[0]);
  }
}
ok(blueish.length === 0, 'no blue or purple colours: ' + (blueish.join(', ') || 'none'));

const html = pub('index.html');
ok(/--accent: #8A671C; --on-accent: #FFFFFF;/.test(html), 'light: Kronara Gold deep gold with white text on it');
ok(/--accent: #D4AF5F; --on-accent: #131313;/.test(html), 'dark: Kronara gold with dark text on it');
ok(/\.btn-primary \{ background: var\(--accent\); color: var\(--on-accent\); \}/.test(html), 'buttons on the accent use its text colour');
ok(['light', 'dark', 'system'].every((t) => html.includes('data-themepick="' + t + '"')), 'Light / Dark / System choice in the menu');
ok(/ev\.data\.kind !== 'kronara-theme'/.test(html) && /ev\.origin !== location\.origin/.test(html), 'inside the dashboard it follows the dashboard theme (same-origin messages only)');
ok(/get\('theme'\) === 'light'/.test(html), 'the dashboard passes its theme when the frame loads');

// My phone alerts: every row is a switch like "All inbox alerts off", no bare tick boxes.
{
  const start = html.indexOf('const swRow = '), end = html.indexOf('devEl.innerHTML', start);
  const alerts = html.slice(start, end);
  ok(start > 0 && /<label class="sw"><input type="checkbox" role="switch" id="pref_\$\{key\}"/.test(alerts), 'alert rows are switches');
  ok((alerts.match(/type="checkbox"/g) || []).length === (alerts.match(/role="switch"/g) || []).length, 'every tick box on the page is a switch');
  ok(/onchange="savePushPref\('\$\{key\}', this\.checked\)"/.test(alerts), 'same save as before');
  ok(/const row = \(key, label, hint\) => swRow\(key, label, hint, true\)/.test(alerts) && /const optRow = \(key, label, hint\) => swRow\(key, label, hint, false\)/.test(alerts), 'unset = on for normal rows, off for opt-in rows');
}
// Contrast: text and buttons in both themes.
const L = (h) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
const cr = (a, b) => { const x = L(a), y = L(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
for (const [name, t] of [['light', { bg: '#F4F1EA', surface: '#FFFFFF', text: '#1E1D1A', muted: '#6B665C', accent: '#8A671C', on: '#FFFFFF' }],
  ['dark', { bg: '#131313', surface: '#1D1D1D', text: '#EDEDED', muted: '#8E8E8E', accent: '#D4AF5F', on: '#131313' }]]) {
  ok(cr(t.text, t.bg) >= 7 && cr(t.muted, t.bg) >= 4.5 && cr(t.muted, t.surface) >= 4.5, name + ': text and muted text readable');
  ok(cr(t.on, t.accent) >= 4.5, name + ': button text on the accent readable');
}
console.log('kronara-look: all ' + n + ' passed');
