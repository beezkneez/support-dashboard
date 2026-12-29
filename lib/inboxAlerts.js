'use strict';
// Inbox alert switches and studio hand-ups (Jud 2026-12-29).
//
// "Turn all inbox notifications off, but still tell me when a ticket is
// passed to me." One master switch per person silences everything the Inbox
// sends, and leaves the assignment push (and uptime, Kora health and team
// chat, which are not the Inbox) alone.
//
// "Can a business pass a ticket to support from their inbox?" A studio sends
// one of its own tickets, or a conversation from its connected inbox, up to
// Kronara support. escalationText() turns what they send into the text the
// ticket carries: who sent it, their note, the customer, and the conversation.

// Categories pushToAdmins sends that belong to the Inbox.
const INBOX_CATEGORIES = ['ticket', 'reply', 'feature_request'];

// The per-person switch for each push category.
const PUSH_COLUMN = {
  ticket: 'push_new_ticket',
  reply: 'push_user_reply',
  feature_request: 'push_new_feature_request',
  uptime: 'push_uptime',
  kora: 'push_kora',
};

function isInboxCategory(category) {
  return INBOX_CATEGORIES.includes(category);
}

// SQL condition (on admin_users aliased a) that a person still wants this
// push. Column names come only from the fixed map above.
function pushPrefSql(category, alias = 'a') {
  const parts = [];
  const col = PUSH_COLUMN[category];
  if (col) parts.push(`COALESCE(${alias}.${col}, TRUE) = TRUE`);
  if (isInboxCategory(category)) parts.push(`COALESCE(${alias}.push_inbox_off, FALSE) = FALSE`);
  return parts.length ? parts.join(' AND ') : 'TRUE';
}

// Does this admin_users row (or none) still want the Inbox's emails?
// No row = the address isn't a person here, so nothing can switch it off.
function wantsInboxEmail(row) {
  if (!row) return true;
  if (row.push_inbox_off === true) return false;
  if (row.email_new_ticket === false) return false;
  return true;
}

const cap = (v, n) => String(v == null ? '' : v).trim().slice(0, n);

// What a studio sends when it hands a ticket up, cleaned and capped. Trusted
// only as far as the studio's API key, so nothing unbounded gets stored.
function cleanEscalation(body) {
  const b = body || {};
  const msgs = Array.isArray(b.messages) ? b.messages : [];
  return {
    externalId: cap(b.externalId, 120),
    tenantId: b.tenantId == null ? null : cap(b.tenantId, 60),
    escalatedByName: cap(b.escalatedByName, 120),
    escalatedByEmail: cap(b.escalatedByEmail, 200).toLowerCase(),
    note: cap(b.note, 2000),
    customerName: cap(b.customerName, 120),
    customerEmail: cap(b.customerEmail, 200),
    subject: cap(b.subject, 200) || 'Sent up by the studio',
    source: ['ticket', 'gmail', 'facebook', 'whatsapp'].includes(b.source) ? b.source : 'ticket',
    spawn: cap(b.spawn, 120),
    spawnName: cap(b.spawnName, 120),
    callbackUrl: cap(b.callbackUrl, 300),
    messages: msgs.slice(-40).map(m => ({
      from: cap(m && m.from, 200),
      at: cap(m && m.at, 40),
      body: cap(m && m.body, 4000),
    })).filter(m => m.body),
  };
}

const SOURCE_WORD = { ticket: 'their support tickets', gmail: 'their email inbox', facebook: 'their Facebook messages', whatsapp: 'their WhatsApp messages' };

// The ticket text: readable on its own, in the Inbox and in the email.
function escalationText(e) {
  const who = e.escalatedByName || e.escalatedByEmail || 'Studio staff';
  const studio = e.spawnName || e.spawn || 'the studio';
  const lines = [];
  lines.push(`${who} at ${studio} sent this up from ${SOURCE_WORD[e.source] || 'their inbox'}.`);
  if (e.note) lines.push('', 'Their note:', e.note);
  if (e.customerName || e.customerEmail) {
    lines.push('', 'Customer: ' + [e.customerName, e.customerEmail ? `<${e.customerEmail}>` : ''].filter(Boolean).join(' '));
  }
  if (e.messages.length) {
    lines.push('', '── Conversation so far ──');
    for (const m of e.messages) {
      lines.push('', `${m.from || 'Unknown'}${m.at ? ' · ' + m.at : ''}`, m.body);
    }
  }
  return lines.join('\n').slice(0, 60000);
}

module.exports = { INBOX_CATEGORIES, PUSH_COLUMN, isInboxCategory, pushPrefSql, wantsInboxEmail, cleanEscalation, escalationText };
