'use strict';

// "Here's a copy of your conversation" (Jud, 2026-12-31): when support closes
// a chat or ticket, the person gets one email with the whole thread, so they
// have it to look back on. Used by Kronara support tickets (server.js, PATCH
// /api/tickets/:id to resolved or closed) and Kicket support (close in
// lib/kicketSupport.js).
//
// Sent only when support actually answered (a closed bug report nobody
// replied to gets nothing), only to a real email address, and only once per
// close unless something new was said since the last copy.

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const isEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(e || ''));
const firstName = (n) => String(n || '').trim().split(/\s+/)[0] || '';

// Pure. A time as people in Alberta read it (Kronara and Kicket are in Edmonton).
// Alberta is UTC-6 all year (Etc/GMT+6: the sign is flipped in that name).
function when(at) {
  const d = new Date(at);
  if (isNaN(d)) return '';
  return d.toLocaleString('en-CA', { timeZone: 'Etc/GMT+6', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) + ' MT';
}

// Pure. Should closing send a copy? msgs: [{ mine (their message), agent (support's), at }].
// lastSent: when the previous copy went (null = never).
function shouldSend(email, msgs, lastSent) {
  if (!isEmail(email)) return false;
  const list = Array.isArray(msgs) ? msgs : [];
  if (!list.some(m => m.agent)) return false;
  if (!lastSent) return true;
  const t = new Date(lastSent).getTime();
  return list.some(m => new Date(m.at).getTime() > t);
}

// Pure. The header: the brand's logo when there is one (logo: { src, alt, width, height }), else its name.
function headerHtml(o) {
  const l = o.logo;
  return l && /^https:\/\//i.test(l.src)
    ? `<img src="${esc(l.src)}" alt="${esc(l.alt || o.brand)}" width="${+l.width || 140}" height="${+l.height || 37}" style="display:block;border:0;height:auto;">`
    : esc(o.brand);
}

// Pure. The email. o: { brand, name, msgs: [{ who, mine, body, at }], footer, link, linkText, logo }.
function transcriptHtml(o) {
  const msgs = (o.msgs || []).filter(m => String(m.body || '').trim());
  return `<div style="font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111;">
  <div style="background:#0E0E0E;color:#C9A24A;padding:16px 20px;border-radius:10px 10px 0 0;font-weight:800;letter-spacing:.3px;">${headerHtml(o)}</div>
  <div style="border:1px solid #e5e5e5;border-top:0;padding:20px;border-radius:0 0 10px 10px;">
    <p style="margin:0 0 6px;">Hi ${esc(firstName(o.name) || 'there')},</p>
    <p style="margin:0 0 16px;color:#444;">Thanks for getting in touch. Here's a copy of your conversation with ${esc(o.brand)}, for your records.</p>
    ${msgs.map(m => `<div style="margin:0 0 10px;padding:10px 12px;border-radius:8px;${m.mine ? 'background:#f4f3f0;' : 'border-left:3px solid #C9A24A;background:#fff;'}">
      <div style="font-size:12px;color:#666;margin-bottom:3px;"><b style="color:#111;">${esc(m.mine ? 'You' : (m.who || o.brand))}</b>${m.at ? ' · ' + esc(when(m.at)) : ''}</div>
      <div style="white-space:pre-wrap;">${esc(m.body)}</div></div>`).join('')}
    ${o.link ? `<p style="margin:18px 0 0;"><a href="${esc(o.link)}" style="display:inline-block;background:#C9A24A;color:#111;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700;">${esc(o.linkText || 'Get in touch again')}</a></p>` : ''}
    <p style="color:#777;font-size:12px;margin-top:16px;">${esc(o.footer || '')}</p>
  </div></div>`;
}

module.exports = { transcriptHtml, headerHtml, shouldSend, when, isEmail };
