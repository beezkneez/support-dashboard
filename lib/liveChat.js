'use strict';

// Live chat with Kronara support (Jud, 2026-12-16).
//
// A staff member's "Talk to a human" in Kora already arrives here as a ticket,
// and a reply here already lands back in their Kora chat. This adds the live
// part: who on the support team is at their desk right now, so Kora can say
// "Kronara support is online" instead of "they'll be in touch", and a page
// where those chats update by themselves.
//
// Someone counts as online when they set themselves Online on the Live chat
// page and that page has checked in within PRESENCE_SEC. Closing the page, or
// the laptop going to sleep, drops them off without anyone pressing anything.

const PRESENCE_SEC = 120;     // the page checks in every 30s; this allows for a missed few
const LIVE_HOURS = 2;         // a chat nobody touched for this long drops off the page
const STATUSES = ['online', 'away', 'offline'];

function cleanStatus(s) {
  const v = String(s || '').toLowerCase();
  return STATUSES.includes(v) ? v : null;
}

// Pure. Is this presence row someone who can take a chat right now?
// row: { status, last_seen, dashboard_hosts }. host: the studio's hostname, or ''.
function isOnline(row, now, host) {
  if (!row || row.status !== 'online' || !row.last_seen) return false;
  if (now - new Date(row.last_seen).getTime() > PRESENCE_SEC * 1000) return false;
  // Someone limited to certain studios only takes chats from those.
  if (row.dashboard_hosts && host) {
    const hosts = String(row.dashboard_hosts).split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    if (!hosts.includes(String(host).toLowerCase())) return false;
  }
  return true;
}

// May this person take live chats? Pages as the dashboard reported them; null
// means everything (admins, and anyone signed in here directly).
function canTakeChats(dashboardPages) {
  if (dashboardPages === null || dashboardPages === undefined) return true;
  return String(dashboardPages).split(',').map(s => s.trim()).includes('livechat');
}

module.exports = { PRESENCE_SEC, LIVE_HOURS, STATUSES, cleanStatus, isOnline, canTakeChats };
