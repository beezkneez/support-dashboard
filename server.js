require('dotenv').config();

const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcrypt');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');
const path = require('path');

const app = express();

// Health check — must be first, before any middleware
app.get('/health', (req, res) => res.send('ok'));

// Shared Google Ads sign-in callback for every studio: one redirect URI registered
// with Google, forwarded to whichever studio started the connect. Holds no tokens.
app.get('/google-ads/callback', require('./lib/adsRelay').relayHandler(() => process.env.GOOGLE_ADS_RELAY_SECRET || ''));
// Same hub, same secret, for Facebook Ads (Meta lists this address on its app).
app.get('/facebook-ads/callback', require('./lib/adsRelay').relayHandler(
  () => process.env.META_ADS_RELAY_SECRET || process.env.GOOGLE_ADS_RELAY_SECRET || '',
  require('./lib/adsRelay').FACEBOOK));

// 25mb to leave room for several screenshots attached to one reply, each
// base64-encoded inline — the same way an inbound ticket's screenshot
// already travels.
app.use(express.json({ limit: '25mb' }));
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));
// Which build is running, so an open page notices a new version and switches
// over at its next page change (public/vendor/auto-refresh.js). Not under
// /api, so the dashboard passes it to every signed-in role; no data in it.
const BUILD_ID = process.env.RAILWAY_DEPLOYMENT_ID || String(Date.now());
app.get('/__build', (req, res) => { res.setHeader('Cache-Control', 'no-store'); res.json({ build: BUILD_ID }); });
app.use(express.static(path.join(__dirname, 'public')));

// Request logging
app.use((req, res, next) => {
  console.log(`[req] ${req.method} ${req.url}`);
  next();
});

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });

// Screenshots attached to a reply, a chat message, or an inbound ticket. Same
// scheme rule everywhere (here and in the client's render-time checks): only
// ever accept an http(s) link or an actual image data URL. Capped so nobody
// can wedge an unbounded array into the body-size limit.
const MAX_SHOT_ATTACHMENTS = 6;
function normalizeImageUrls(input) {
  const list = Array.isArray(input) ? input : (input ? [input] : []);
  return list.filter(u => typeof u === 'string' && /^(https?:\/\/|data:image\/)/i.test(u))
             .slice(0, MAX_SHOT_ATTACHMENTS);
}

// ── Resend ──────────────────────────────────────────────────────────
let Resend;
try { Resend = require('resend').Resend; } catch(e) {}

const inboxAlerts = require('./lib/inboxAlerts');
const closeEmail = require('./lib/closeEmail');

function getResend() {
  if (!Resend || !process.env.RESEND_API_KEY) return null;
  return new Resend(process.env.RESEND_API_KEY);
}

// Resolves true when Resend accepted it, false otherwise -- never throws.
// Existing callers ignore the result; the uptime monitor records it.
// The Inbox's own emails (new ticket, replies, passed back, no reply) go to
// ADMIN_EMAIL as before, unless that address is a person here who switched
// them off: "Email me as well" off, or "All inbox alerts off" on.
async function sendInboxMail(mail) {
  try {
    const to = String(mail && mail.to || '').trim();
    if (!to) return false;
    const row = (await pool.query(
      `SELECT email_new_ticket, push_inbox_off FROM admin_users WHERE LOWER(email)=LOWER($1) LIMIT 1`, [to])).rows[0];
    if (!inboxAlerts.wantsInboxEmail(row)) return false;
  } catch (e) { console.error('[email] inbox switch check:', e.message); }
  return sendMail(mail);
}

async function sendMail({ to, subject, html, replyTo, from }) {
  const resend = getResend();
  if (!resend) { console.log('[email] Resend not configured, skipping'); return false; }
  try {
    const r = await resend.emails.send({
      from: from || process.env.RESEND_FROM || 'Support <support@example.com>',
      to: Array.isArray(to) ? to : [to],
      subject,
      html,
      replyTo
    });
    // resend v3 reports API errors in the result rather than throwing.
    if (r && r.error) { console.error('[email] Failed:', r.error.message || r.error); return false; }
    console.log(`[email] Sent to ${to}: ${subject}`);
    return true;
  } catch(e) {
    console.error('[email] Failed:', e.message);
    return false;
  }
}

// ── Dev Tracker Progress Tree — fixed taxonomy + starter seed ─────────
// The tree structure below is drawn directly from aradia-time's real nav
// (ADMIN_NAV, BOOKING_NAV, _portalGroups in that app's public/index.html),
// plus dedicated top-level branches for the public booking site and for
// Party Calendar/TSPS/Requests (each of which also appears, unavoidably, as
// a settings leaf under Admin > Scheduling — see the `cross-ref` labels
// below; work is never tagged to those four leaves directly, only to the
// dedicated branch, so they read "not tracked yet" by design, not neglect).
// Listed parent-before-child so a single pass can resolve parent_id by slug.
const DEV_TREE_SEED = [
  // ── Top-level branches ──
  { slug: 'admin', parent: null, label: 'Admin' },
  { slug: 'booking_staff', parent: null, label: 'Booking (Staff Management)' },
  { slug: 'public_booking', parent: null, label: 'Public Booking Site' },
  { slug: 'portal', parent: null, label: 'Portal' },
  { slug: 'party_calendar', parent: null, label: 'Party Calendar' },
  { slug: 'tsps', parent: null, label: 'TSPS' },
  { slug: 'requests_subsystem', parent: null, label: 'Requests' },
  { slug: 'launch_readiness', parent: null, label: 'Public Launch Readiness' },

  // ── Admin groups ──
  { slug: 'admin.payroll', parent: 'admin', label: 'Payroll' },
  { slug: 'admin.staff', parent: 'admin', label: 'Staff' },
  { slug: 'admin.education', parent: 'admin', label: 'Education' },
  { slug: 'admin.leases', parent: 'admin', label: 'Leases & Rentals' },
  { slug: 'admin.comms', parent: 'admin', label: 'Communication' },
  { slug: 'admin.sched', parent: 'admin', label: 'Scheduling' },
  { slug: 'admin.finance', parent: 'admin', label: 'Finance & Billing' },
  { slug: 'admin.studio', parent: 'admin', label: 'Studio Settings' },
  { slug: 'admin.system', parent: 'admin', label: 'System' },
  // Admin > Payroll
  ...['Pay Periods', 'Notices', 'Late', 'Flagged', 'Export & Reports', 'Sent History', 'Settings']
    .map((label, i) => ({ slug: `admin.payroll.${i}`, parent: 'admin.payroll', label })),
  // Admin > Staff
  ...['Staff Directory', 'Per-Staff Features', 'Quick Permissions', 'Checklists', 'Contracts', 'Certs & Compliance', 'Tax & Banking', 'Write-ups', 'Training Records', 'Settings']
    .map((label, i) => ({ slug: `admin.staff.${i}`, parent: 'admin.staff', label })),
  // Admin > Education
  ...['Manuals', 'Videos', 'Categories', 'Media Library', 'Module Builder', 'Assignments', 'Staff Progress']
    .map((label, i) => ({ slug: `admin.education.${i}`, parent: 'admin.education', label })),
  // Admin > Leases & Rentals
  ...['Subleases', 'Rentals'].map((label, i) => ({ slug: `admin.leases.${i}`, parent: 'admin.leases', label })),
  // Admin > Communication
  ...['Staff Announcement', 'Mass Message', 'Announcement', 'Emails & Branding', 'Polls', 'Community Feed']
    .map((label, i) => ({ slug: `admin.comms.${i}`, parent: 'admin.comms', label })),
  // Admin > Scheduling (cross-ref leaves — never tag cards here directly)
  { slug: 'admin.sched.0', parent: 'admin.sched', label: 'TSPS settings (tracked under the TSPS branch)' },
  { slug: 'admin.sched.1', parent: 'admin.sched', label: 'Requests settings (tracked under the Requests branch)' },
  { slug: 'admin.sched.2', parent: 'admin.sched', label: 'Party settings (tracked under the Party Calendar branch)' },
  { slug: 'admin.sched.3', parent: 'admin.sched', label: 'Requests dashboard (tracked under the Requests branch)' },
  // Admin > Finance & Billing
  ...['Stripe Finance', 'Subscription'].map((label, i) => ({ slug: `admin.finance.${i}`, parent: 'admin.finance', label })),
  // Admin > Studio Settings
  ...['General', 'Modules', 'Themes', 'Theme Builder', 'Portal', 'App Tour', 'Danger Zone']
    .map((label, i) => ({ slug: `admin.studio.${i}`, parent: 'admin.studio', label })),
  // Admin > System
  ...['Dev Tracker', 'Changelog', 'Analytics', 'Freeze Logs', 'Portal Activity']
    .map((label, i) => ({ slug: `admin.system.${i}`, parent: 'admin.system', label })),

  // ── Booking (Staff Management) groups ──
  { slug: 'booking_staff.core', parent: 'booking_staff', label: 'Core' },
  { slug: 'booking_staff.people', parent: 'booking_staff', label: 'People' },
  { slug: 'booking_staff.classes', parent: 'booking_staff', label: 'Classes & Scheduling' },
  { slug: 'booking_staff.sell', parent: 'booking_staff', label: 'Sell & Promote' },
  { slug: 'booking_staff.comms', parent: 'booking_staff', label: 'Communication' },
  { slug: 'booking_staff.marketing', parent: 'booking_staff', label: 'Marketing' },
  { slug: 'booking_staff.account', parent: 'booking_staff', label: 'Account' },
  ...['Dashboard', 'Schedule', 'My Schedule', 'My Store', 'Pickups', 'My Settings']
    .map((label, i) => ({ slug: `booking_staff.core.${i}`, parent: 'booking_staff.core', label })),
  ...['Students', 'Student Analysis', 'Staff']
    .map((label, i) => ({ slug: `booking_staff.people.${i}`, parent: 'booking_staff.people', label })),
  ...['Class Types', 'All Classes', 'Categories', 'Skills', 'Tags', 'Par-Q Form', 'Waiver', 'Registration Questionnaire', 'Make-up Credits', 'Auto Cancel/Postpone', 'Locations & Rooms', 'Holidays & Closures']
    .map((label, i) => ({ slug: `booking_staff.classes.${i}`, parent: 'booking_staff.classes', label })),
  ...['Sales & Analytics', 'Memberships & Passes', 'Storefronts', 'Events & Tickets', 'Promo Codes', 'Gift Cards']
    .map((label, i) => ({ slug: `booking_staff.sell.${i}`, parent: 'booking_staff.sell', label })),
  ...['Announcements', 'Student Chat']
    .map((label, i) => ({ slug: `booking_staff.comms.${i}`, parent: 'booking_staff.comms', label })),
  { slug: 'booking_staff.marketing.0', parent: 'booking_staff.marketing', label: 'Guest Page (tracked under Public Booking Site)' },
  ...['Leads', 'Newsletter', 'Texts', 'Settings']
    .map((label, i) => ({ slug: `booking_staff.marketing.${i + 1}`, parent: 'booking_staff.marketing', label })),
  ...['Billing', 'Taxes & Fees', 'Check-in QR', 'Preferences']
    .map((label, i) => ({ slug: `booking_staff.account.${i}`, parent: 'booking_staff.account', label })),

  // ── Public Booking Site (guest.html / member.html — live at book.aradiafitness.app) ──
  { slug: 'public_booking.guest', parent: 'public_booking', label: 'Guest Landing & Signup' },
  { slug: 'public_booking.member', parent: 'public_booking', label: 'Member App' },
  ...['Hero/Schedule/Pricing/Testimonials/FAQ Content', 'Signup & Checkout Flow']
    .map((label, i) => ({ slug: `public_booking.guest.${i}`, parent: 'public_booking.guest', label })),
  ...['Class Booking', 'Account & Billing', 'Passes & Memberships', 'Shop Checkout', 'Notifications', 'Set-Password/Auth']
    .map((label, i) => ({ slug: `public_booking.member.${i}`, parent: 'public_booking.member', label })),

  // ── Portal groups ──
  { slug: 'portal.yearglance', parent: 'portal', label: 'Year at a Glance' },
  { slug: 'portal.importantinfo', parent: 'portal', label: 'Important Info' },
  { slug: 'portal.edu', parent: 'portal', label: 'Education' },
  { slug: 'portal.studios', parent: 'portal', label: 'Studios' },
  { slug: 'portal.collab', parent: 'portal', label: 'Projects' },
  { slug: 'portal.onboarding', parent: 'portal', label: 'My Info' },
  { slug: 'portal.news', parent: 'portal', label: 'News' },
  { slug: 'portal.leaderboard', parent: 'portal', label: 'Leaderboard' },
  ...['Calendar'].map((label, i) => ({ slug: `portal.yearglance.${i}`, parent: 'portal.yearglance', label })),
  ...['Pages'].map((label, i) => ({ slug: `portal.importantinfo.${i}`, parent: 'portal.importantinfo', label })),
  ...['Manuals', 'Videos', 'Modules', 'Favourites', 'Categories', 'Module Builder', 'Media Library', 'Staff Meetings', 'Training Registration', 'Resources']
    .map((label, i) => ({ slug: `portal.edu.${i}`, parent: 'portal.edu', label })),
  ...['Equipment', 'Inventory', 'Incidents', 'Sign Out']
    .map((label, i) => ({ slug: `portal.studios.${i}`, parent: 'portal.studios', label })),
  ...['Projects'].map((label, i) => ({ slug: `portal.collab.${i}`, parent: 'portal.collab', label })),
  ...['Certifications', 'My Training', 'Contract', 'Subleases', 'Tax & Banking', 'Checklist', 'Policies', 'Emergency Contact', 'Feature Request']
    .map((label, i) => ({ slug: `portal.onboarding.${i}`, parent: 'portal.onboarding', label })),
  ...["News", "What's New"].map((label, i) => ({ slug: `portal.news.${i}`, parent: 'portal.news', label })),
  ...['Promo Leaderboard'].map((label, i) => ({ slug: `portal.leaderboard.${i}`, parent: 'portal.leaderboard', label })),

  // ── Party Calendar (own branch — see cross-ref note above) ──
  ...['Calendar Board (v2)', 'Booking/Request Intake', 'Settings (colour, sender name)', 'Notification Categories', 'Admin Permissions']
    .map((label, i) => ({ slug: `party_calendar.${i}`, parent: 'party_calendar', label })),

  // ── TSPS (own branch) ──
  ...['Shift Board/Calendar', 'Shift Categories (colour/keyword config)', 'Settings (sender name)', 'Notification Categories', 'Digest']
    .map((label, i) => ({ slug: `tsps.${i}`, parent: 'tsps', label })),

  // ── Requests (own branch) ──
  ...['Requests Dashboard (proposals)', 'Settings (colour, sender name)', 'Notification Categories', 'Request → Class Conversion']
    .map((label, i) => ({ slug: `requests_subsystem.${i}`, parent: 'requests_subsystem', label })),

  // ── Public Launch Readiness — each leaf here also gets its own seed card (below) ──
  { slug: 'launch_readiness.noshow_fee', parent: 'launch_readiness', label: 'No-show/Late-Cancel Fee Charging' },
  { slug: 'launch_readiness.stripe_migration', parent: 'launch_readiness', label: 'Stripe Account Migration Verification' },
  { slug: 'launch_readiness.legacy_billing', parent: 'launch_readiness', label: 'Legacy Member Billing Migration Tool' },
  { slug: 'launch_readiness.golive_checklist', parent: 'launch_readiness', label: 'Go-Live Checklist' },
  { slug: 'launch_readiness.cancel_policy', parent: 'launch_readiness', label: 'Cancel-Policy Field Consistency' },
  { slug: 'launch_readiness.guest_content', parent: 'launch_readiness', label: 'Guest Page Content Completeness' },
].map((n, i) => ({ ...n, sortOrder: i }));

// Starter Dev Tracker cards, tagged at group level (not every leaf) except
// under Public Launch Readiness, where each concrete gap gets its own card.
// seedKey makes every row idempotent to re-insert — never touched again
// after the first successful boot, so a rename/edit here later does nothing.
const DEV_TREE_CARD_SEED = [
  { section: 'admin.payroll', title: 'Payroll — pay periods, export, notices', status: 'done', description: 'Pay period review, flag/late handling, export & reports, sent history all built and in production use.' },
  { section: 'admin.staff', title: 'Staff directory, onboarding & permissions', status: 'done', description: 'Directory, checklists, contracts, certs, tax/banking, write-ups, training records, per-staff features and quick permissions all shipped.' },
  { section: 'admin.education', title: 'Admin-side Education tooling', status: 'backlog', description: 'EDU LMS absorption from the standalone Aradia EDU site into Admin > Education (module builder, assignment cross-linking) is in progress on the edu-integration worktree.' },
  { section: 'admin.leases', title: 'Subleases & rentals', status: 'done', description: 'Sublease and rental management built; sublease e-sign flow shipped.' },
  { section: 'admin.comms', title: 'Staff & studio communication tools', status: 'done', description: 'Staff announcements, mass message, announcements, email branding, polls, community feed all shipped.' },
  { section: 'admin.sched', title: 'Scheduling settings hub', status: 'done', description: 'The unified settings screen holding TSPS/Requests/Party recipients is built; see the TSPS, Requests and Party Calendar branches for the actual subsystem work.' },
  { section: 'admin.finance', title: 'Stripe Finance & Subscription (Kronara billing)', status: 'done', description: 'Platform-level Stripe finance view and Kronara subscription billing shipped.' },
  { section: 'admin.studio', title: 'Studio Settings', status: 'done', description: 'General, Modules, Themes, Theme Builder, Portal settings, App Tour, Danger Zone all built.' },
  { section: 'admin.system', title: 'System tools', status: 'done', description: 'In-app Dev Tracker (now superseded by support-dashboard), Changelog authoring, Analytics, Freeze Logs, Portal Activity all shipped.' },
  { section: 'booking_staff.core', title: 'Booking daily-ops screens', status: 'done', description: 'Dashboard, Schedule, My Schedule, My Store, Pickups, My Settings all shipped.' },
  { section: 'booking_staff.people', title: 'Students & staff management (booking side)', status: 'done', description: 'Student roster, student analysis, staff list all built.' },
  { section: 'booking_staff.classes', title: 'Classes & scheduling configuration', status: 'done', description: 'Class types, categories, skills, tags, Par-Q, waiver, registration questionnaire, make-up credits, auto cancel/postpone, locations & rooms, holidays all shipped.' },
  { section: 'booking_staff.sell', title: 'Sell & Promote', status: 'done', description: 'Sales & analytics, memberships & passes, storefronts, events & tickets, promo codes, gift cards all built.' },
  { section: 'booking_staff.comms', title: 'Booking-side communication', status: 'done', description: 'Announcements and student chat shipped.' },
  { section: 'booking_staff.marketing', title: 'Marketing tools — newsletter & leads', status: 'backlog', description: 'Newsletter segmentation and lead automations are active work on the aradia-newsletter worktree; guest page editor and texts are built.' },
  { section: 'booking_staff.account', title: 'Account settings (billing, fees, check-in)', status: 'done', description: 'Billing, taxes & fees, check-in QR, preferences all shipped.' },
  { section: 'public_booking.guest', title: 'Public guest landing & signup/checkout', status: 'done', description: 'guest.html sales page and signup/checkout flow are live in production at book.aradiafitness.app.' },
  { section: 'public_booking.member', title: 'Member app (booking, account, shop)', status: 'done', description: 'member.html full member app — class booking, account/billing, passes, shop checkout — is live in production.' },
  { section: 'portal.yearglance', title: 'Year at a Glance', status: 'done', description: 'Portal calendar view shipped.' },
  { section: 'portal.importantinfo', title: 'Important Info pages', status: 'done', description: 'Shipped.' },
  { section: 'portal.edu', title: 'Portal Education', status: 'backlog', description: 'Same EDU LMS absorption effort as Admin Education — module builder, favourites, media library integration ongoing.' },
  { section: 'portal.studios', title: 'Studios (equipment, inventory, incidents)', status: 'done', description: 'Equipment, inventory, incident reporting, sign-out all shipped.' },
  { section: 'portal.collab', title: 'Projects', status: 'done', description: 'Shipped.' },
  { section: 'portal.onboarding', title: 'My Info (certs, training, contracts, tax)', status: 'done', description: 'Certifications, my training, contract, subleases, tax & banking, checklist, policies, emergency contact, feature request form all shipped.' },
  { section: 'portal.news', title: "News & What's New", status: 'done', description: 'Shipped.' },
  { section: 'portal.leaderboard', title: 'Promo Leaderboard', status: 'done', description: 'Shipped.' },
  { section: 'party_calendar', title: 'Party Calendar v2', status: 'done', description: 'Reworked with independent colour and sender-name/notification settings (2026-09-05 rework).' },
  { section: 'tsps', title: 'TSPS', status: 'done', description: 'Reworked with independent colour and sender-name/notification settings (2026-09-05 rework).' },
  { section: 'requests_subsystem', title: 'Requests / class proposals', status: 'done', description: 'Requests dashboard and proposal-to-class conversion shipped, independent notification settings split out.' },
  { section: 'launch_readiness.noshow_fee', title: 'No-show/late-cancel fee Stripe charging', status: 'backlog', description: 'no_show_fee_cents/late_cancel_fee_cents are settable in tenant settings but never actually charged via Stripe — contrast with membership_hold_fee_cents, which is.' },
  { section: 'launch_readiness.stripe_migration', title: 'Stripe member-payment account migration verification', status: 'backlog', description: 'Confirm member payments are landing in the new connected account (acct_1U6IrI...), not the original (acct_1PssVL...), per docs/STRIPE-SAFETY.md.' },
  { section: 'launch_readiness.legacy_billing', title: 'Legacy member billing migration tool', status: 'backlog', description: "Existing Aradia members are still billed via Groovio's own saved-card scheduler, not real Stripe Subscriptions; a bulk-import/migration tool doesn't exist yet per docs/STRIPE_MIGRATION_PLAN.md." },
  { section: 'launch_readiness.golive_checklist', title: 'Go-live checklist', status: 'backlog', description: 'No dedicated go-live checklist exists for a booking launch; needs to be written and tracked somewhere durable.' },
  { section: 'launch_readiness.cancel_policy', title: 'Cancel-policy field consistency', status: 'backlog', description: 'Admin UI may write class_types.cancel_hours, which code comments say is "stored and never read," while enforcement reads class_sessions.cancel_lock_hours. Verify and reconcile.' },
  { section: 'launch_readiness.guest_content', title: 'Guest page content completeness (Aradia)', status: 'backlog', description: 'Hero/schedule/pricing/testimonials/FAQ population status for Aradia specifically is unconfirmed from static analysis; needs a live check against book.aradiafitness.app.' },
].map((c, i) => ({ ...c, seedKey: `seed.v1.${c.section}.${i}` }));

// ── Database Init ───────────────────────────────────────────────────
async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS admin_users (
        id         SERIAL PRIMARY KEY,
        email      TEXT NOT NULL UNIQUE,
        password   TEXT NOT NULL,
        name       TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS sessions (
        id         TEXT PRIMARY KEY,
        admin_id   INTEGER REFERENCES admin_users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '7 days')
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS apps (
        id         SERIAL PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE,
        slug       TEXT NOT NULL UNIQUE,
        api_key    TEXT NOT NULL UNIQUE,
        color      TEXT DEFAULT '#6366f1',
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS tickets (
        id          TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        app_id      INTEGER REFERENCES apps(id) ON DELETE SET NULL,
        external_id TEXT,
        tenant_id   INTEGER,
        from_email  TEXT NOT NULL,
        from_name   TEXT,
        type        TEXT DEFAULT 'message',
        subject     TEXT,
        status      TEXT DEFAULT 'open',
        priority    TEXT DEFAULT 'normal',
        created_at  TIMESTAMPTZ DEFAULT NOW(),
        updated_at  TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS ticket_messages (
        id           SERIAL PRIMARY KEY,
        ticket_id    TEXT REFERENCES tickets(id) ON DELETE CASCADE,
        sender_type  TEXT NOT NULL,
        sender_name  TEXT,
        sender_email TEXT,
        body         TEXT NOT NULL,
        source       TEXT DEFAULT 'app',
        created_at   TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS ticket_notes (
        id         SERIAL PRIMARY KEY,
        ticket_id  TEXT REFERENCES tickets(id) ON DELETE CASCADE,
        admin_id   INTEGER REFERENCES admin_users(id),
        body       TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS tenants (
        id                    SERIAL PRIMARY KEY,
        app_id                INTEGER REFERENCES apps(id) ON DELETE SET NULL,
        name                  TEXT NOT NULL,
        slug                  TEXT,
        owner_email           TEXT,
        plan_name             TEXT DEFAULT 'starter',
        stripe_customer_id    TEXT,
        stripe_subscription_id TEXT,
        plan_price            INTEGER DEFAULT 0,
        plan_interval         TEXT DEFAULT 'month',
        subscription_status   TEXT DEFAULT 'active',
        current_period_end    TIMESTAMPTZ,
        card_brand            TEXT,
        card_last4            TEXT,
        notes                 TEXT,
        created_at            TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // ── Kronara app directory ────────────────────────────────────────────
    // The Kronara mobile app is ONE binary serving every spawn: you open it,
    // find your studio, and it points its WebView at that studio's deployment.
    // For a newly spawned studio to appear WITHOUT an App Store release, the
    // studio list has to be served from here.
    //
    // These columns extend `tenants` rather than living in their own table:
    // it is the same real-world entity, and a second table would mean two
    // answers to "which studios exist". A row is created by the billing/admin
    // flow OR by a spawn announcing itself — whichever happens first — and the
    // two are matched on slug.
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS base_url TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS member_url TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS logo_url TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS brand_color TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS member_name TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS build TEXT`).catch(()=>{});
    // Operator kill switch — hide a studio from the app without touching the
    // spawn. Deliberately never written by the self-registration hook.
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS listed BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants (LOWER(slug))`).catch(()=>{});

    // Spawn tag (which studio a ticket came from) + per-app callback URL for reply-back.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS spawn TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS spawn_name TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS callback_url TEXT`).catch(()=>{});
    // Kora. Every spawn now routes ALL support here rather than to its own
    // studio admin, so this has to carry enough for the whole triage: the chat
    // that produced the ticket, the screenshot, and where the person was.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS ai_session_id TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS image_url TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS page_context JSONB DEFAULT '{}'::jsonb`).catch(()=>{});
    // Set when it has been handed down to the studio's own admin, which is the
    // only way a ticket becomes visible on a spawn at all now.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS forwarded_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS forwarded_by TEXT`).catch(()=>{});
    // Which way it came in. 'studio' means the person addressed it to their own
    // studio and it went straight there — it is here to be seen, not answered,
    // so it must not sit in the queue looking like work.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS destination TEXT DEFAULT 'kronara'`).catch(()=>{});
    // A studio-bound ticket that has gone quiet. Set by the spawn's nightly
    // sweep, cleared when someone here has looked — this is what replaces
    // reading every studio's queue to check they are keeping up.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS stale_at TIMESTAMPTZ`).catch(()=>{});
    // Live chat (2026-12-16): a staff member's Kora chat handed to us is live
    // from the moment it arrives until someone ends it here (or it goes quiet;
    // see lib/liveChat.js). Presence is who on the support team is taking chats.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS live_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS live_ended_at TIMESTAMPTZ`).catch(()=>{});
    // The name a support person shows as in chats (2026-12-16), and a screen
    // the staff member in a live chat is sharing with us.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS chat_name TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS screen_share_id INTEGER`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS screen_share_status TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS screen_share_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`CREATE TABLE IF NOT EXISTS live_chat_presence (
      admin_id   INTEGER PRIMARY KEY REFERENCES admin_users(id) ON DELETE CASCADE,
      status     TEXT NOT NULL DEFAULT 'offline',
      last_seen  TIMESTAMPTZ)`).catch((e) => console.error('[live chat] presence table:', e.message));
    // Lets an admin attach a screenshot to their reply, same as a user can when
    // filing the ticket.
    await client.query(`ALTER TABLE ticket_messages ADD COLUMN IF NOT EXISTS image_url TEXT`).catch(()=>{});
    // Multiple screenshots per message/ticket. Additive alongside the old
    // singular image_url column so existing rows (and any spawn still on the
    // old single-imageUrl webhook contract) keep rendering — new writers
    // populate both, with image_url set to the first of image_urls.
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS image_urls TEXT[]`).catch(()=>{});
    await client.query(`ALTER TABLE ticket_messages ADD COLUMN IF NOT EXISTS image_urls TEXT[]`).catch(()=>{});
    // Push, per device. Support is answered only here now, so “I did not see
    // it” is a real failure. endpoint is UNIQUE so re-subscribing the same
    // browser updates its row instead of doubling every notification.
    await client.query(`
      CREATE TABLE IF NOT EXISTS push_subscriptions (
        id         SERIAL PRIMARY KEY,
        admin_id   INTEGER REFERENCES admin_users(id) ON DELETE CASCADE,
        endpoint   TEXT NOT NULL UNIQUE,
        p256dh     TEXT NOT NULL,
        auth       TEXT NOT NULL,
        label      TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        last_ok    TIMESTAMPTZ
      )
    `).catch(()=>{});
    // Email and push are independent switches, defaulting on — an admin who
    // has never touched the settings should still be told about a ticket.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_new_ticket BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_user_reply BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS email_new_ticket BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_new_feature_request BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_uptime BOOLEAN DEFAULT TRUE`).catch(()=>{});
    // Kora health alerts (2026-11-19): the hourly check's last reading per studio.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_kora BOOLEAN DEFAULT TRUE`).catch(()=>{});
    // Kicket support's own phone alert (2026-12-31, lib/kicketSupport.js).
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_kicket BOOLEAN DEFAULT TRUE`).catch(()=>{});
    // Team chat on the Kronara dashboard (2026-12-29): its own switch.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_chat BOOLEAN DEFAULT TRUE`).catch(()=>{});
    // Dashboard Reminders have their own switch (Jud, 2026-12-31).
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_reminders BOOLEAN DEFAULT TRUE`).catch(()=>{});
    // Passing a ticket to a teammate (Jud, 2026-12-24): who it is with, and
    // their own switch for the push that says so.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_assigned BOOLEAN DEFAULT TRUE`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS assigned_admin_id INTEGER`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS assigned_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS assigned_by TEXT`).catch(()=>{});
    // Inbox alert switches (Jud 2026-12-29): one switch for everything the
    // Inbox sends, leaving "passed to me" on; and an optional email for that.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS push_inbox_off BOOLEAN DEFAULT FALSE`).catch(()=>{});
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS email_assigned BOOLEAN DEFAULT FALSE`).catch(()=>{});
    // A studio sending one of its own tickets up to us (Jud 2026-12-29).
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS escalated_by TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS escalate_note TEXT`).catch(()=>{});
    // When the "copy of your conversation" email last went (lib/closeEmail.js, 2026-12-31).
    await client.query(`ALTER TABLE tickets ADD COLUMN IF NOT EXISTS copy_sent_at TIMESTAMPTZ`).catch(()=>{});
    await client.query(`CREATE TABLE IF NOT EXISTS kora_health_state (
      app_id INTEGER PRIMARY KEY, stale_count INTEGER NOT NULL DEFAULT 0, bad_count INTEGER NOT NULL DEFAULT 0,
      stale_topics TEXT, checked_at TIMESTAMPTZ, last_stale_alert_at TIMESTAMPTZ)`).catch((e) => console.error('[kora health] state table:', e.message));
    // Support pages this person may open, as last reported by the Kronara
    // dashboard ("tickets,requests"). NULL = everything (admins, and anyone
    // who signs in here directly). Used to keep push to what they can see.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS dashboard_pages TEXT`).catch(()=>{});
    // Studio web addresses (hostnames) this person may see, as last reported
    // by the dashboard. NULL = every studio.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS dashboard_hosts TEXT`).catch(()=>{});
    // A long-lived credential for an admin's own scripts/tools -- generated
    // from an already-logged-in session, so it never has to pass Turnstile
    // itself. Plaintext, same as apps.api_key below; this table already holds
    // nothing more sensitive than that.
    await client.query(`ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS personal_token TEXT`).catch(()=>{});
    await client.query(`ALTER TABLE apps ADD COLUMN IF NOT EXISTS callback_url TEXT`).catch(()=>{});
    // Auto-configure the Aradia Time reply-back URL (only if not already set).
    await client.query(
      `UPDATE apps SET callback_url=$1 WHERE slug='aradia-time' AND (callback_url IS NULL OR callback_url='')`,
      [process.env.ARADIA_CALLBACK_URL || 'https://aradiafitness.app']
    ).catch(()=>{});

    // ── Feature requests ──────────────────────────────────────────────
    // A staff member on any spawn submits one of these from their own app.
    // It lands here as raw intake (status 'new'); reviewing it means giving
    // it a category/priority/assignee/timeline and moving it onto dev_tracker,
    // which is the actual working backlog. Shaped exactly like `tickets`:
    // spawn/spawn_name/callback_url travel on the ROW (set from the submit
    // call), not looked up through `apps` or `tenants`, so a brand-new spawn
    // works with zero dashboard-side configuration — same reasoning as
    // tickets.callback_url above.
    await client.query(`
      CREATE TABLE IF NOT EXISTS feature_requests (
        id            TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        app_id        INTEGER REFERENCES apps(id) ON DELETE SET NULL,
        external_id   TEXT,
        spawn         TEXT,
        spawn_name    TEXT,
        callback_url  TEXT,
        from_email    TEXT NOT NULL,
        from_name     TEXT,
        title         TEXT NOT NULL,
        description   TEXT DEFAULT '',
        status        TEXT DEFAULT 'new',
        moved_to      TEXT,
        moved_at      TIMESTAMPTZ,
        moved_by      TEXT,
        created_at    TIMESTAMPTZ DEFAULT NOW(),
        updated_at    TIMESTAMPTZ DEFAULT NOW()
      )
    `).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_feature_requests_status ON feature_requests (status, created_at DESC)`).catch(()=>{});
    // Whether the spawn was actually told, not just whether we tried. The
    // move used to fire the callback unawaited and report "notified" purely
    // from having a callback_url/key/external_id to try with -- a real
    // request moved, updated here, and the studio never heard, with nothing
    // in the UI or logs to say so. `notify_error` is the last failure reason,
    // shown next to a Retry action so a spawn that was briefly down isn't a
    // dead end.
    await client.query(`ALTER TABLE feature_requests ADD COLUMN IF NOT EXISTS notified BOOLEAN DEFAULT FALSE`).catch(()=>{});
    await client.query(`ALTER TABLE feature_requests ADD COLUMN IF NOT EXISTS notify_error TEXT`).catch(()=>{});
    // The timeline typed into the move form only ever existed as a request
    // body -- dev_tracker.timeline_note is the only place it landed. A retry
    // had nothing real to resend and would have quietly sent an empty one.
    // Copied here at move time so a retry (or an audit of what was actually
    // communicated) doesn't depend on the dev_tracker card surviving unedited.
    await client.query(`ALTER TABLE feature_requests ADD COLUMN IF NOT EXISTS timeline_note TEXT DEFAULT ''`).catch(()=>{});
    // Screenshot(s) attached to the original submission — same shape as
    // ticket_messages.image_urls, but on the request itself: unlike a ticket,
    // a feature request's opening description lives on this row, not as a
    // first feature_request_messages row.
    await client.query(`ALTER TABLE feature_requests ADD COLUMN IF NOT EXISTS image_urls TEXT[]`).catch(()=>{});

    // Two-way thread on a feature request, same shape as ticket_messages --
    // lets an admin ask a clarifying question instead of only ever being able
    // to move it or leave it. Kept as its own table (not folded into
    // ticket_messages) because a feature request isn't a ticket: no status
    // machine, no forwarding, and it needs to survive independently of
    // whether the request has been moved onto dev_tracker.
    await client.query(`
      CREATE TABLE IF NOT EXISTS feature_request_messages (
        id                 SERIAL PRIMARY KEY,
        feature_request_id TEXT REFERENCES feature_requests(id) ON DELETE CASCADE,
        sender_type        TEXT NOT NULL,
        sender_name        TEXT,
        sender_email       TEXT,
        body               TEXT NOT NULL,
        image_url          TEXT,
        source             TEXT DEFAULT 'app',
        created_at         TIMESTAMPTZ DEFAULT NOW()
      )
    `).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_feature_request_messages_fr ON feature_request_messages (feature_request_id, created_at)`).catch(()=>{});
    await client.query(`ALTER TABLE feature_request_messages ADD COLUMN IF NOT EXISTS image_urls TEXT[]`).catch(()=>{});

    // Internal notes on a feature request, same shape as ticket_notes -- for
    // context an admin wants to leave for themselves without it ever going
    // to the requester.
    await client.query(`
      CREATE TABLE IF NOT EXISTS feature_request_notes (
        id                 SERIAL PRIMARY KEY,
        feature_request_id TEXT REFERENCES feature_requests(id) ON DELETE CASCADE,
        admin_id           INTEGER REFERENCES admin_users(id),
        body               TEXT NOT NULL,
        created_at         TIMESTAMPTZ DEFAULT NOW()
      )
    `).catch(()=>{});

    // Dev Tracker — the actual working backlog. A near-exact port of the
    // Kanban that used to live inside Aradia's own admin, moved here because
    // every spawn feeds it, not just Aradia. `source_request_id` links a card
    // back to the intake row so "who asked for this" and "when did we tell
    // them" survive past the move; it is nullable because Jud can also add a
    // card directly, with nothing behind it to notify.
    await client.query(`
      CREATE TABLE IF NOT EXISTS dev_tracker (
        id                TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        source_request_id TEXT REFERENCES feature_requests(id) ON DELETE SET NULL,
        title             TEXT NOT NULL,
        description       TEXT DEFAULT '',
        status            TEXT DEFAULT 'backlog',
        priority          TEXT DEFAULT 'normal',
        category          TEXT DEFAULT '',
        assigned_to       TEXT DEFAULT '',
        timeline_note     TEXT DEFAULT '',
        completed_at      TIMESTAMPTZ,
        completed_by      TEXT DEFAULT '',
        created_at        TIMESTAMPTZ DEFAULT NOW()
      )
    `).catch(()=>{});

    // Dev Tracker Progress Tree — a fixed, hierarchical taxonomy of every
    // section of an app (aradia-time to start), so a Dev Tracker card can be
    // tagged to a section and roll up into a live % complete bar per branch.
    // app_id-scoped so a future second product's tree never collides with
    // this one. section_id/seed_key on dev_tracker are fully additive and
    // nullable -- every existing card (Aradia's and Kronara Build's) simply
    // has section_id=NULL and stays invisible to the tree.
    await client.query(`
      CREATE TABLE IF NOT EXISTS tree_sections (
        id         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        app_id     INTEGER REFERENCES apps(id) ON DELETE CASCADE,
        parent_id  TEXT REFERENCES tree_sections(id) ON DELETE CASCADE,
        slug       TEXT NOT NULL,
        label      TEXT NOT NULL,
        sort_order INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (app_id, slug)
      )
    `).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_tree_sections_parent ON tree_sections (parent_id)`).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_tree_sections_app ON tree_sections (app_id)`).catch(()=>{});
    await client.query(`ALTER TABLE dev_tracker ADD COLUMN IF NOT EXISTS section_id TEXT REFERENCES tree_sections(id) ON DELETE SET NULL`).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_dev_tracker_section ON dev_tracker (section_id)`).catch(()=>{});
    // Guards the one-time starter-card seed below against ever duplicating,
    // even across repeated boots -- NULL (every normal card) is never
    // constrained by the partial unique index.
    await client.query(`ALTER TABLE dev_tracker ADD COLUMN IF NOT EXISTS seed_key TEXT`).catch(()=>{});
    await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_dev_tracker_seed_key ON dev_tracker (seed_key) WHERE seed_key IS NOT NULL`).catch(()=>{});

    // ── Changelog ("What's New") — one list per app, broadcast to every spawn ──
    // Every spawn on the same codebase ships the same underlying changes, so
    // authoring lives here once instead of duplicated per studio. Scoped by
    // app_id (not spawn) since content is shared across all of an app's
    // spawns; app_id keeps "Aradia Time" and any other registered app's
    // changelogs from leaking into each other. Announcing broadcasts to
    // every spawn registered under `tenants` for that app -- this is the one
    // place this differs from feature_requests: that's a 1:1 callback, this
    // is 1:many.
    await client.query(`
      CREATE TABLE IF NOT EXISTS changelog_entries (
        id            TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        app_id        INTEGER REFERENCES apps(id) ON DELETE CASCADE,
        version_label TEXT,
        title         TEXT NOT NULL,
        body          JSONB DEFAULT '[]',
        category      TEXT DEFAULT '',
        audience      TEXT DEFAULT 'all',
        published     BOOLEAN DEFAULT FALSE,
        announced_at  TIMESTAMPTZ,
        created_by    TEXT,
        created_at    TIMESTAMPTZ DEFAULT NOW(),
        updated_at    TIMESTAMPTZ DEFAULT NOW()
      )
    `).catch(()=>{});
    await client.query(`CREATE INDEX IF NOT EXISTS idx_changelog_entries_app ON changelog_entries (app_id, published, audience, created_at DESC)`).catch(()=>{});
    // Read state is per (app, viewer) -- keyed on email, not spawn, since it's
    // the same person's "have I seen this" regardless of which studio they're
    // asking from. spawn is kept as a plain column for auditing only.
    await client.query(`
      CREATE TABLE IF NOT EXISTS changelog_reads (
        app_id     INTEGER NOT NULL,
        user_email TEXT NOT NULL,
        entry_id   TEXT NOT NULL,
        spawn      TEXT,
        read_at    TIMESTAMPTZ DEFAULT NOW(),
        PRIMARY KEY (app_id, user_email, entry_id)
      )
    `).catch(()=>{});

    // Seed default admin if not exists
    if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
      const existing = await client.query('SELECT id FROM admin_users WHERE email=$1', [process.env.ADMIN_EMAIL]);
      if (existing.rows.length === 0) {
        const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 10);
        await client.query('INSERT INTO admin_users (email, password, name) VALUES ($1,$2,$3)',
          [process.env.ADMIN_EMAIL, hash, 'Admin']);
        console.log('[init] Default admin created:', process.env.ADMIN_EMAIL);
      }
    }

    // Seed default apps if none exist
    const appsExist = await client.query('SELECT COUNT(*) as c FROM apps');
    if (parseInt(appsExist.rows[0].c) === 0) {
      const key1 = 'sk_' + uuidv4().replace(/-/g, '');
      const key2 = 'sk_' + uuidv4().replace(/-/g, '');
      await client.query(
        `INSERT INTO apps (name, slug, api_key, color) VALUES
         ('Aradia Time', 'aradia-time', $1, '#f59e0b'),
         ('Kronara Build', 'kronara-build', $2, '#6366f1')`,
        [key1, key2]
      );
      console.log('[init] Default apps created');
      console.log('[init] Aradia Time API key:', key1);
      console.log('[init] Kronara Build API key:', key2);
    }

    // Seed the Dev Tracker Progress Tree for Aradia Time, once. Guarded on
    // tree_sections being empty for that app_id -- never re-runs after the
    // first successful boot, so a label Jud renames later is never clobbered.
    const aradiaApp = await client.query(`SELECT id FROM apps WHERE slug='aradia-time'`);
    const aradiaAppId = aradiaApp.rows[0]?.id;
    if (aradiaAppId) {
      const treeExist = await client.query('SELECT COUNT(*) as c FROM tree_sections WHERE app_id=$1', [aradiaAppId]);
      if (parseInt(treeExist.rows[0].c) === 0) {
        const slugToId = {};
        for (const node of DEV_TREE_SEED) {
          const parentId = node.parent ? slugToId[node.parent] : null;
          const r = await client.query(
            `INSERT INTO tree_sections (app_id, parent_id, slug, label, sort_order)
             VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (app_id, slug) DO UPDATE SET slug=EXCLUDED.slug
             RETURNING id`,
            [aradiaAppId, parentId, node.slug, node.label, node.sortOrder]
          );
          slugToId[node.slug] = r.rows[0].id;
        }
        console.log(`[init] Dev tracker tree seeded (${DEV_TREE_SEED.length} sections)`);

        let cardCount = 0;
        for (const card of DEV_TREE_CARD_SEED) {
          const sectionId = slugToId[card.section];
          if (!sectionId) continue;
          const done = card.status === 'done';
          await client.query(
            `INSERT INTO dev_tracker (title, description, status, category, section_id, seed_key, completed_at, completed_by)
             VALUES ($1,$2,$3,'Seed',$4,$5,$6,$7)
             ON CONFLICT (seed_key) WHERE seed_key IS NOT NULL DO NOTHING`,
            [card.title, card.description, card.status, sectionId, card.seedKey, done ? new Date().toISOString() : null, done ? 'Seed' : '']
          );
          cardCount++;
        }
        console.log(`[init] Dev tracker starter cards seeded (${cardCount})`);
      }
    }

    // ── Uptime monitor (lib/uptime.js) ─────────────────────────────────
    // The site list is data, edited on the Uptime page, not a list in code.
    // State (status, since when, failure streak) sits on the site row so a
    // restart keeps the running clock and never re-sends an alert.
    await client.query(`
      CREATE TABLE IF NOT EXISTS uptime_sites (
        id                   SERIAL PRIMARY KEY,
        name                 TEXT NOT NULL,
        url                  TEXT NOT NULL,
        paused               BOOLEAN NOT NULL DEFAULT FALSE,
        sort_order           INTEGER NOT NULL DEFAULT 0,
        status               TEXT NOT NULL DEFAULT 'unknown',
        status_since         TIMESTAMPTZ,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        first_fail_at        TIMESTAMPTZ,
        last_checked_at      TIMESTAMPTZ,
        last_ok              BOOLEAN,
        last_status_code     INTEGER,
        last_response_ms     INTEGER,
        last_error           TEXT,
        created_at           TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    // Asleep: set by the Kronara dashboard while it has the studio asleep (lib/uptime.js sleepState).
    await client.query(`ALTER TABLE uptime_sites ADD COLUMN IF NOT EXISTS asleep_since TIMESTAMPTZ`);
    await client.query(`ALTER TABLE uptime_sites ADD COLUMN IF NOT EXISTS waking_since TIMESTAMPTZ`);
    // Raw results, pruned to 30 days by the monitor (~1440 rows/site/day).
    await client.query(`
      CREATE TABLE IF NOT EXISTS uptime_checks (
        id          BIGSERIAL PRIMARY KEY,
        site_id     INTEGER NOT NULL REFERENCES uptime_sites(id) ON DELETE CASCADE,
        checked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ok          BOOLEAN NOT NULL,
        status_code INTEGER,
        response_ms INTEGER,
        error       TEXT
      )
    `);
    await client.query(`CREATE INDEX IF NOT EXISTS idx_uptime_checks_site_time ON uptime_checks (site_id, checked_at DESC)`);
    await client.query(`CREATE INDEX IF NOT EXISTS idx_uptime_checks_time ON uptime_checks (checked_at)`);
    // One row per outage: opened on the down transition, closed on recovery.
    // Kept indefinitely -- a few rows a year.
    await client.query(`
      CREATE TABLE IF NOT EXISTS uptime_incidents (
        id            SERIAL PRIMARY KEY,
        site_id       INTEGER NOT NULL REFERENCES uptime_sites(id) ON DELETE CASCADE,
        started_at    TIMESTAMPTZ NOT NULL,
        ended_at      TIMESTAMPTZ,
        error         TEXT,
        status_code   INTEGER,
        down_email_ok BOOLEAN,
        up_email_ok   BOOLEAN
      )
    `);
    await client.query(`CREATE INDEX IF NOT EXISTS idx_uptime_incidents_site ON uptime_incidents (site_id, started_at DESC)`);
    await client.query(`CREATE TABLE IF NOT EXISTS uptime_settings (key TEXT PRIMARY KEY, value TEXT)`);
    // Seed once. The marker (not "table is empty") is what stops a re-seed,
    // so removing every site on the page stays removed after a restart.
    const uptimeSeeded = await client.query(`SELECT 1 FROM uptime_settings WHERE key='seeded'`);
    if (uptimeSeeded.rows.length === 0) {
      for (const [i, s] of uptimeSeedSites().entries()) {
        await client.query(`INSERT INTO uptime_sites (name, url, sort_order) VALUES ($1,$2,$3)`, [s.name, s.url, i]);
      }
      await client.query(`INSERT INTO uptime_settings (key, value) VALUES ('seeded', NOW()::text) ON CONFLICT (key) DO NOTHING`);
      console.log('[init] Uptime sites seeded');
    }

    console.log('[init] Database ready');
  } finally {
    client.release();
  }
}

// ── Auth Middleware ──────────────────────────────────────────────────
// Requests passed on by the Kronara dashboard (dashboard.kronara.app/support).
// The dashboard has already signed the person in and checked which pages they
// may open; it proves that with SUPPORT_BRIDGE_TOKEN, a secret only it holds.
// The person gets their own admin_users row (made on first visit) so replies,
// notes and phone notifications are theirs.
function bridgeTokenOk(supplied) {
  const expected = String(process.env.SUPPORT_BRIDGE_TOKEN || '').trim();
  if (!expected) return false;
  const a = Buffer.from(String(supplied || ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(a, b); } catch (e) { return false; }
}
async function adminFromBridge(req) {
  const email = String(req.headers['x-operator-email'] || '').trim().toLowerCase();
  if (!email) return null;
  let name = '';
  try { name = decodeURIComponent(String(req.headers['x-operator-name'] || '')).slice(0, 80); } catch (e) {}
  const pages = req.headers['x-operator-role'] === 'admin' ? null : String(req.headers['x-operator-pages'] || '');
  let row = (await pool.query(`SELECT id, email, name FROM admin_users WHERE LOWER(email)=$1`, [email])).rows[0];
  if (!row) {
    // No password anyone knows: this row is only ever reached through the dashboard.
    const hash = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);
    row = (await pool.query(
      `INSERT INTO admin_users (email, password, name) VALUES ($1,$2,$3)
       ON CONFLICT (email) DO UPDATE SET email=EXCLUDED.email RETURNING id, email, name`,
      [email, hash, name || email.split('@')[0]])).rows[0];
  }
  const scope = bridgeScope(req);
  await pool.query(`UPDATE admin_users SET dashboard_pages=$1, dashboard_hosts=$2 WHERE id=$3`,
    [pages, scope ? scope.join(',') : null, row.id]).catch(() => {});
  return row;
}

// ── Studio limit for dashboard staff ──
// The dashboard can limit a person to certain studios. Studios are told apart
// by their web address: every ticket and request records the address of the
// studio app it came from (callback_url). null = no limit. Only read from a
// request that carries the real bridge secret.
function bridgeScope(req) {
  if (req.headers['x-bridge-token'] === undefined || !bridgeTokenOk(req.headers['x-bridge-token'])) return null;
  if (String(req.headers['x-operator-scope'] || 'all') === 'all') return null;
  return String(req.headers['x-operator-hosts'] || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
}
const HOST_SQL = (col) => `lower(substring(${col} from '^https?://([^/:?#]+)'))`;
function hostOf(u) { try { return new URL(String(u)).hostname.toLowerCase(); } catch (e) { return ''; } }
// One ticket / request / directory row: refuse it outside the person's studios.
function scopeGuard(sqlFor) {
  return async (req, res, next) => {
    const scope = bridgeScope(req);
    if (!scope) return next();
    try {
      const q = sqlFor(req);
      if (!q) return next();
      const row = (await pool.query(q.sql, q.params)).rows[0];
      if (!row) return next();                       // the route says "not found" itself
      if ([row.h1, row.h2].some(h => h && scope.includes(h))) return next();
      return res.status(404).json({ ok: false, reason: 'Not found' });
    } catch (e) {
      console.error('[scope]', e.message);
      return res.status(500).json({ ok: false, reason: 'Server error' });
    }
  };
}
app.use('/api/tickets/:id', scopeGuard(req => ({ sql: `SELECT ${HOST_SQL('callback_url')} h1 FROM tickets WHERE id=$1`, params: [req.params.id] })));
app.use('/api/requests/:id', scopeGuard(req => ({ sql: `SELECT ${HOST_SQL('callback_url')} h1 FROM feature_requests WHERE id=$1`, params: [req.params.id] })));
app.use('/api/tenants/:id', scopeGuard(req => /^\d+$/.test(req.params.id)
  ? { sql: `SELECT ${HOST_SQL('base_url')} h1, ${HOST_SQL('member_url')} h2 FROM tenants WHERE id=$1`, params: [req.params.id] }
  : null));

async function requireAdmin(req, res, next) {
  if (req.headers['x-bridge-token'] !== undefined) {
    if (!bridgeTokenOk(req.headers['x-bridge-token'])) return res.status(401).json({ ok: false, reason: 'Invalid bridge token' });
    const admin = await adminFromBridge(req).catch(e => { console.error('[bridge]', e.message); return null; });
    if (!admin) return res.status(401).json({ ok: false, reason: 'No operator on the bridged request' });
    req.admin = admin;
    req.viaDashboard = true;
    return next();
  }
  // A personal token (Authorization: Bearer ...) is the escape hatch for an
  // admin's own scripts -- it skips the browser login (and the Turnstile
  // check on it) entirely, since it can only ever be minted from a session
  // that already passed that check once. Session cookie/header still works
  // exactly as before for the browser itself.
  const bearer = /^Bearer\s+(.+)$/i.exec(req.headers['authorization'] || '');
  if (bearer) {
    const result = await pool.query(
      `SELECT id, email, name FROM admin_users WHERE personal_token=$1`,
      [bearer[1].trim()]
    );
    if (result.rows.length === 0) return res.status(401).json({ ok: false, reason: 'Invalid token' });
    req.admin = result.rows[0];
    return next();
  }

  const token = req.cookies?.session || req.headers['x-session'];
  if (!token) return res.status(401).json({ ok: false, reason: 'Not authenticated' });

  const result = await pool.query(
    `SELECT a.id, a.email, a.name FROM sessions s
     JOIN admin_users a ON a.id = s.admin_id
     WHERE s.id=$1 AND s.expires_at > NOW()`,
    [token]
  );
  if (result.rows.length === 0) return res.status(401).json({ ok: false, reason: 'Session expired' });
  req.admin = result.rows[0];
  next();
}

async function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'];
  if (!key) return res.status(401).json({ ok: false, reason: 'Missing API key' });

  const result = await pool.query('SELECT * FROM apps WHERE api_key=$1', [key]);
  if (result.rows.length === 0) return res.status(401).json({ ok: false, reason: 'Invalid API key' });
  req.app = result.rows[0];
  next();
}

// Cloudflare Turnstile check for /api/auth/login. Off entirely (returns ok)
// when TURNSTILE_SECRET_KEY isn't set, so a deploy with no key configured
// behaves exactly as it did before this existed. Never throws: a network
// hiccup talking to Cloudflare must not be able to lock everyone out of login.
async function verifyTurnstile(token, ip) {
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret) return { ok: true };
  if (!token) return { ok: false, reason: 'Please complete the verification check.' };
  try {
    const body = new URLSearchParams({ secret, response: String(token) });
    if (ip) body.set('remoteip', String(ip));
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
    });
    const j = await r.json();
    if (!j || !j.success) return { ok: false, reason: 'Verification check failed — please try again.' };
    return { ok: true };
  } catch (e) {
    console.error('Turnstile verify error:', e.message);
    // Fail open: a Cloudflare outage should not be able to take down login.
    return { ok: true };
  }
}

// Public: the login page needs the site key (safe to expose by design) before
// it can render the Turnstile widget. Empty string means the feature is off.
app.get('/api/config', (req, res) => {
  res.json({ ok: true, turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '' });
});

// ── Auth Routes ─────────────────────────────────────────────────────
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password, turnstileToken } = req.body;
    if (!email || !password) return res.json({ ok: false, reason: 'Email and password required' });

    const tsCheck = await verifyTurnstile(turnstileToken, req.ip);
    if (!tsCheck.ok) return res.json({ ok: false, reason: tsCheck.reason, captchaFailed: true });

    const result = await pool.query('SELECT * FROM admin_users WHERE email=$1', [email.toLowerCase().trim()]);
    if (result.rows.length === 0) return res.json({ ok: false, reason: 'Invalid credentials' });

    const admin = result.rows[0];
    const match = await bcrypt.compare(password, admin.password);
    if (!match) return res.json({ ok: false, reason: 'Invalid credentials' });

    const sessionId = uuidv4();
    await pool.query('INSERT INTO sessions (id, admin_id) VALUES ($1,$2)', [sessionId, admin.id]);

    res.cookie('session', sessionId, { httpOnly: true, maxAge: 7 * 24 * 60 * 60 * 1000, sameSite: 'lax' });
    res.json({ ok: true, admin: { id: admin.id, email: admin.email, name: admin.name } });
  } catch(e) {
    console.error(e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/auth/logout', async (req, res) => {
  const token = req.cookies?.session;
  if (token) await pool.query('DELETE FROM sessions WHERE id=$1', [token]);
  res.clearCookie('session');
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAdmin, (req, res) => {
  res.json({ ok: true, admin: req.admin });
});

// Mints a new personal token for the caller, overwriting any previous one --
// there is only ever one live at a time, so losing it means generating a
// replacement rather than needing it revoked separately. Returned once: it
// is never stored anywhere the admin can read it back, same as a password.
app.post('/api/auth/personal-token', requireAdmin, async (req, res) => {
  try {
    const token = crypto.randomBytes(32).toString('hex');
    await pool.query('UPDATE admin_users SET personal_token=$1 WHERE id=$2', [token, req.admin.id]);
    res.json({ ok: true, token });
  } catch (e) {
    console.error('[auth/personal-token]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── App Webhook Routes (called by aradia-time / kronara-build) ──────
app.post('/api/hooks/ticket', requireApiKey, async (req, res) => {
  try {
    const { externalId, tenantId, fromEmail, fromName, type, subject, body, spawn, spawnName, callbackUrl,
            aiSessionId, imageUrl, imageUrls, pageContext, destination } = req.body;
    if (!fromEmail || !body) return res.json({ ok: false, reason: 'fromEmail and body required' });

    // An older spawn sends no destination at all. Treating that as ours is the
    // safe reading — it is what every ticket meant before this existed, and the
    // alternative silently files a studio's traffic as already handled.
    const dest = destination === 'studio' ? 'studio' : 'kronara';

    // Unlike the reply endpoints, an inbound ticket is trusted as-is (it comes
    // from our own spawn's API key, not a browser) — still capped so nothing
    // unbounded lands in the array column.
    const shots = (Array.isArray(imageUrls) ? imageUrls : (imageUrl ? [imageUrl] : []))
      .filter(u => typeof u === 'string' && u).slice(0, MAX_SHOT_ATTACHMENTS);
    const shot = shots[0] || imageUrl || null;

    const ticketId = uuidv4();
    await pool.query(
      `INSERT INTO tickets (id, app_id, external_id, tenant_id, from_email, from_name, type, subject, spawn, spawn_name, callback_url,
                            ai_session_id, image_url, image_urls, page_context, destination)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
      [ticketId, req.app.id, externalId || null, tenantId || null,
       fromEmail, fromName || null, type || 'message', subject || '(no subject)', spawn || null, spawnName || null, callbackUrl || null,
       aiSessionId || null, shot, shots.length ? shots : null, JSON.stringify(pageContext || {}), dest]
    );
    // A Kora chat for us is a live chat: it shows on the Live chat page.
    if (aiSessionId && dest === 'kronara') {
      await pool.query(`UPDATE tickets SET live_at=NOW() WHERE id=$1`, [ticketId]).catch(() => {});
    }

    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'user',$2,$3,$4,'app')`,
      [ticketId, fromName || fromEmail, fromEmail, body]
    );

    // A studio-bound ticket is recorded and visible here, and deliberately
    // silent.
    //
    // It is somebody else's to answer, and it already notified them on their
    // own spawn. Pushing it here too would put every studio's own business on
    // one phone — which is the bottleneck this routing removed, rebuilt as a
    // notification stream. What DOES get pushed is one of these going
    // unanswered; see /api/hooks/ticketStale.
    if (dest === 'studio') {
      return res.json({ ok: true, ticketId, silent: true });
    }

    // Push first: it is the one that arrives while you are away from an inbox,
    // and it is what makes answering support only here safe — nothing gets
    // missed because nobody happened to be looking at their email.
    pushToAdmins(
      (aiSessionId ? '💬 Live chat' : type === 'bug' ? '🐛 Bug' : '💬 Support') + ' · ' + (spawnName || spawn || req.app.name),
      (fromName || fromEmail) + ': ' + (subject || body),
      aiSessionId ? '/#livechat' : '/', 'ticket', callbackUrl
    );

    // Notify admin via email
    const dashUrl = dashboardLinkUrl();
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${req.app.name}] ${type === 'bug' ? '🐛 Bug' : '💬 Message'}: ${subject || '(no subject)'}`,
      html: `
        <div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
          <div style="background:${req.app.color};color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
            <strong>${req.app.name}</strong> — New ${type === 'bug' ? 'Bug Report' : 'Support Message'}
          </div>
          <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
            <p><strong>From:</strong> ${fromName || ''} &lt;${fromEmail}&gt;</p>
            <p><strong>Subject:</strong> ${subject || '(none)'}</p>
            <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
            <div style="white-space:pre-wrap;">${body}</div>
            <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
            <a href="${dashUrl}" style="display:inline-block;background:${req.app.color};color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;">
              View in Dashboard
            </a>
          </div>
        </div>
      `,
      replyTo: fromEmail
    });

    res.json({ ok: true, ticketId });
  } catch(e) {
    console.error('[hooks/ticket]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// A spawn's staff member submits a feature request — same shape and the same
// silent-success contract as /api/hooks/ticket: this never blocks the
// submitting app on whether the dashboard could reach a database.
app.post('/api/hooks/featureRequest', requireApiKey, async (req, res) => {
  try {
    const { externalId, fromEmail, fromName, title, description, spawn, spawnName, callbackUrl, imageUrl, imageUrls } = req.body;
    if (!fromEmail || !title) return res.json({ ok: false, reason: 'fromEmail and title required' });
    const shots = normalizeImageUrls(imageUrls && imageUrls.length ? imageUrls : imageUrl);

    const id = uuidv4();
    await pool.query(
      `INSERT INTO feature_requests (id, app_id, external_id, spawn, spawn_name, callback_url, from_email, from_name, title, description, image_urls)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [id, req.app.id, externalId || null, spawn || null, spawnName || null, callbackUrl || null,
       fromEmail, fromName || null, title, description || '', shots.length ? shots : null]
    );

    pushToAdmins(
      '💡 Feature request · ' + (spawnName || spawn || req.app.name),
      (fromName || fromEmail) + ': ' + title,
      '/', 'feature_request', callbackUrl
    );

    res.json({ ok: true, requestId: id });
  } catch(e) {
    console.error('[hooks/featureRequest]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// A spawn asking, on a staff member's behalf, what's published for them.
// `seeAdmin` is the SPAWN's own permission check (changelog_admin) for that
// viewer -- the dashboard trusts it the same way it trusts `fromEmail`
// elsewhere, since the spawn already authenticated the person locally before
// ever calling here. Additive: seeAdmin=true gets audience='all' entries too.
app.post('/api/hooks/getChangelogEntries', requireApiKey, async (req, res) => {
  try {
    const { email, seeAdmin, spawn } = req.body || {};
    if (!email) return res.json({ ok: false, reason: 'email required' });
    const params = [req.app.id, email];
    let audClause = `ce.audience='all'`;
    if (seeAdmin) audClause = `(ce.audience='all' OR ce.audience='admin')`;
    const r = await pool.query(
      `SELECT ce.*, (cr.entry_id IS NOT NULL) AS is_read FROM changelog_entries ce
       LEFT JOIN changelog_reads cr ON cr.app_id=ce.app_id AND cr.entry_id=ce.id AND LOWER(cr.user_email)=LOWER($2)
       WHERE ce.app_id=$1 AND ce.published=TRUE AND ${audClause}
       ORDER BY ce.created_at DESC`,
      params
    );
    res.json({
      ok: true,
      entries: r.rows.map(e => ({
        id: e.id, versionLabel: e.version_label || '', title: e.title,
        body: Array.isArray(e.body) ? e.body : [], category: e.category || '',
        audience: e.audience || 'all', announcedAt: e.announced_at,
        createdAt: e.created_at, read: !!e.is_read,
      })),
    });
  } catch(e) {
    console.error('[hooks/getChangelogEntries]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/hooks/markChangelogsRead', requireApiKey, async (req, res) => {
  try {
    const { email, seeAdmin, spawn, category, notCategory } = req.body || {};
    if (!email) return res.json({ ok: false, reason: 'email required' });
    let audClause = `audience='all'`;
    if (seeAdmin) audClause = `(audience='all' OR audience='admin')`;
    // Optional: only one category's entries (category), or all but one
    // (notCategory) -- a staff app with a page per area (e.g. Booking's own
    // What's new) marks only what that page showed. Neither = everything.
    const params = [req.app.id, email, spawn || null];
    let catClause = '';
    if (category) { params.push(String(category)); catClause = ` AND COALESCE(category,'')=$4`; }
    else if (notCategory) { params.push(String(notCategory)); catClause = ` AND COALESCE(category,'')<>$4`; }
    await pool.query(
      `INSERT INTO changelog_reads (app_id, user_email, entry_id, spawn)
       SELECT app_id, LOWER($2), id, $3 FROM changelog_entries
       WHERE app_id=$1 AND published=TRUE AND ${audClause}${catClause}
       ON CONFLICT DO NOTHING`,
      params
    );
    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/markChangelogsRead]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// User replies to a ticket (called by the source app)
app.post('/api/hooks/ticket/:id/reply', requireApiKey, async (req, res) => {
  try {
    const { id } = req.params;
    const { fromEmail, fromName, body } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });

    const ticket = await pool.query('SELECT * FROM tickets WHERE id=$1 AND app_id=$2', [id, req.app.id]);
    if (ticket.rows.length === 0) return res.json({ ok: false, reason: 'Ticket not found' });

    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'user',$2,$3,$4,'app')`,
      [id, fromName || fromEmail, fromEmail, body]
    );

    await pool.query(`UPDATE tickets SET updated_at=NOW(), status='open' WHERE id=$1`, [id]);

    // Notify admin
    pushToAdmins(
      '↩ Reply · ' + req.app.name,
      (fromName || fromEmail) + ': ' + body,
      '/', 'reply', ticket.rows[0].callback_url
    );
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${req.app.name}] Reply on: ${ticket.rows[0].subject || '(no subject)'}`,
      html: `
        <div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
          <div style="background:${req.app.color};color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
            <strong>${req.app.name}</strong> — User replied to ticket
          </div>
          <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
            <p><strong>From:</strong> ${fromName || ''} &lt;${fromEmail}&gt;</p>
            <p><strong>Subject:</strong> ${ticket.rows[0].subject || '(none)'}</p>
            <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
            <div style="white-space:pre-wrap;">${body}</div>
          </div>
        </div>
      `,
      replyTo: fromEmail
    });

    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/reply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// User reply forwarded from the source app, keyed by external_id (the app's own ticket id).
app.post('/api/hooks/ticketExtReply', requireApiKey, async (req, res) => {
  try {
    const { externalId, fromEmail, fromName, body, imageUrl, imageUrls } = req.body;
    if (!externalId || !body) return res.json({ ok: false, reason: 'externalId and body required' });
    const ticket = await pool.query('SELECT * FROM tickets WHERE external_id=$1 AND app_id=$2', [externalId, req.app.id]);
    if (ticket.rows.length === 0) return res.json({ ok: false, reason: 'Ticket not found' });
    const id = ticket.rows[0].id;
    // Screenshots on a follow-up reply (2026-12-21: they were dropped here,
    // so a staff member's attachments never reached us).
    const shots = normalizeImageUrls(imageUrls && imageUrls.length ? imageUrls : imageUrl);
    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source, image_url, image_urls)
       VALUES ($1,'user',$2,$3,$4,'app',$5,$6)`,
      [id, fromName || fromEmail, fromEmail, body, shots[0] || null, shots.length ? shots : null]
    );
    await pool.query(`UPDATE tickets SET updated_at=NOW(), status='open' WHERE id=$1`, [id]);
    pushLiveChatMessage(ticket.rows[0], fromName || fromEmail, body);
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${req.app.name}] Reply on: ${ticket.rows[0].subject || '(no subject)'}`,
      html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;"><p><strong>${fromName || ''}</strong> &lt;${fromEmail}&gt; replied:</p><div style="white-space:pre-wrap;background:#f9fafb;padding:12px;border-radius:6px;">${body}</div>${shots.filter(u => /^https?:/i.test(u)).map(u => `<p><a href="${u}"><img src="${u}" alt="Screenshot" style="max-width:100%;border-radius:6px;"></a></p>`).join('')}${shots.some(u => !/^https?:/i.test(u)) ? '<p>📎 Screenshot attached. Open the ticket to see it.</p>' : ''}</div>`,
      replyTo: fromEmail
    });
    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/ticketExtReply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// User replies to a feature request (called by the source app, by dashboard id)
app.post('/api/hooks/featureRequest/:id/reply', requireApiKey, async (req, res) => {
  try {
    const { id } = req.params;
    const { fromEmail, fromName, body } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });

    const fr = await pool.query('SELECT * FROM feature_requests WHERE id=$1 AND app_id=$2', [id, req.app.id]);
    if (fr.rows.length === 0) return res.json({ ok: false, reason: 'Feature request not found' });

    await pool.query(
      `INSERT INTO feature_request_messages (feature_request_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'user',$2,$3,$4,'app')`,
      [id, fromName || fromEmail, fromEmail, body]
    );
    await pool.query(`UPDATE feature_requests SET updated_at=NOW() WHERE id=$1`, [id]);

    pushToAdmins(
      '💡 Reply · ' + req.app.name,
      (fromName || fromEmail) + ': ' + body,
      '/', 'reply', fr.rows[0].callback_url
    );
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${req.app.name}] Reply on: ${fr.rows[0].title || '(no title)'}`,
      html: `
        <div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
          <div style="background:${req.app.color};color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
            <strong>${req.app.name}</strong> — User replied to feature request
          </div>
          <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
            <p><strong>From:</strong> ${fromName || ''} &lt;${fromEmail}&gt;</p>
            <p><strong>Feature request:</strong> ${fr.rows[0].title || '(none)'}</p>
            <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
            <div style="white-space:pre-wrap;">${body}</div>
          </div>
        </div>
      `,
      replyTo: fromEmail
    });

    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/featureRequest/:id/reply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// User reply forwarded from the source app, keyed by external_id (the app's own feature-request id).
app.post('/api/hooks/featureRequestExtReply', requireApiKey, async (req, res) => {
  try {
    const { externalId, fromEmail, fromName, body } = req.body;
    if (!externalId || !body) return res.json({ ok: false, reason: 'externalId and body required' });
    const fr = await pool.query('SELECT * FROM feature_requests WHERE external_id=$1 AND app_id=$2', [externalId, req.app.id]);
    if (fr.rows.length === 0) return res.json({ ok: false, reason: 'Feature request not found' });
    const id = fr.rows[0].id;
    await pool.query(
      `INSERT INTO feature_request_messages (feature_request_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'user',$2,$3,$4,'app')`,
      [id, fromName || fromEmail, fromEmail, body]
    );
    await pool.query(`UPDATE feature_requests SET updated_at=NOW() WHERE id=$1`, [id]);
    pushToAdmins(
      '💡 Reply · ' + req.app.name,
      (fromName || fromEmail) + ': ' + body,
      '/', 'reply', fr.rows[0].callback_url
    );
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${req.app.name}] Reply on: ${fr.rows[0].title || '(no title)'}`,
      html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;"><p><strong>${fromName || ''}</strong> &lt;${fromEmail}&gt; replied:</p><div style="white-space:pre-wrap;background:#f9fafb;padding:12px;border-radius:6px;">${body}</div></div>`,
      replyTo: fromEmail
    });
    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/featureRequestExtReply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// A studio handing a ticket back.
//
// The return leg of /api/tickets/:id/forward. A ticket is passed down because
// it looked like something only that studio could answer; sometimes that is
// wrong — it turns out to be a bug, or they have no idea either. Clearing
// forwarded_at puts it back in this queue and takes it out of theirs, so it is
// somebody's again rather than nobody's.
app.post('/api/hooks/ticketPassBack', requireApiKey, async (req, res) => {
  try {
    const { externalId, note, passedBackBy } = req.body || {};
    if (!externalId) return res.json({ ok: false, reason: 'Missing externalId' });

    const q = await pool.query(
      `SELECT t.*, a.name AS app_name FROM tickets t LEFT JOIN apps a ON a.id=t.app_id
        WHERE t.external_id=$1 AND t.app_id=$2`, [externalId, req.app.id]);
    if (!q.rows.length) return res.json({ ok: false, reason: 'Ticket not found' });
    const t = q.rows[0];

    // destination goes back to ours alongside forwarded_at. A ticket the person
    // addressed to their studio directly arrives here with forwarded_at already
    // NULL, so clearing only that would hand it back and still file it under
    // "with a studio" — visible, and in the one section nobody treats as work.
    // stale_at clears too: it is ours now, and it is not going quiet on anyone.
    await pool.query(
      `UPDATE tickets
          SET forwarded_at=NULL, forwarded_by=NULL, destination='kronara',
              stale_at=NULL, status='open', updated_at=NOW()
        WHERE id=$1`,
      [t.id]
    );
    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'note',$2,'',$3,'dashboard')`,
      [t.id, passedBackBy || 'The studio',
       'Passed back by ' + (passedBackBy || 'the studio') + (note ? ': ' + note : ' — they could not answer it either.')]
    );

    res.json({ ok: true });

    // Worth interrupting for: it was off your list, and now it is back on it
    // with nobody else looking at it.
    pushToAdmins(
      '↩ Back to you · ' + (t.spawn_name || t.spawn || t.app_name || 'A studio'),
      (passedBackBy || 'The studio') + ': ' + (note || t.subject || 'passed a ticket back'),
      '/', 'ticket', t.callback_url
    );
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${t.app_name || 'Support'}] Passed back: ${t.subject || '(no subject)'}`,
      html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
        <div style="background:#6366f1;color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
          <strong>${t.spawn_name || t.spawn || 'A studio'}</strong> — passed a ticket back
        </div>
        <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
          <p><strong>${passedBackBy || 'The studio'}</strong> could not answer this one.</p>
          ${note ? `<div style="white-space:pre-wrap;background:#f8fafc;padding:12px;border-radius:6px;">${note}</div>` : ''}
          <p><strong>Subject:</strong> ${t.subject || '(none)'}</p>
          <p style="margin-top:16px;"><a href="${dashboardLinkUrl()}" style="display:inline-block;background:#6366f1;color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;">Open the dashboard</a></p>
        </div></div>`
    }).catch(() => {});
  } catch (e) {
    console.error('[hooks/ticketPassBack]', e.message);
    res.json({ ok: false, reason: e.message });
  }
});

// ── A studio sends a ticket up to us ──────────────────────────────────────
//
// Jud 2026-12-29: "can a business pass a ticket to support from their inbox?"
// The studio's staff press "Send to Kronara support" on one of their own
// tickets, or on a conversation in their connected inbox, with a short note.
//
// A ticket the person sent straight to their studio is already here (every
// ticket is, filed under "with a studio"), so it is moved into our queue and
// the conversation so far is added to it. A conversation from their email,
// Facebook or WhatsApp inbox is new here: it arrives as a ticket from the
// staff member who sent it, so our replies go back to them, through the
// studio's callback like any other reply. Sending the same one twice is a
// no-op.
app.post('/api/hooks/escalate', requireApiKey, async (req, res) => {
  try {
    const e = inboxAlerts.cleanEscalation(req.body);
    if (!e.externalId) return res.json({ ok: false, reason: 'Missing externalId' });
    if (!e.escalatedByEmail) return res.json({ ok: false, reason: 'Missing the staff member who sent it' });
    const text = inboxAlerts.escalationText(e);
    const by = e.escalatedByName || e.escalatedByEmail;

    const found = (await pool.query(
      `SELECT t.*, a.name AS app_name FROM tickets t LEFT JOIN apps a ON a.id=t.app_id
        WHERE t.external_id=$1 AND t.app_id=$2`, [e.externalId, req.app.id])).rows[0];
    if (found && found.escalated_at) return res.json({ ok: true, ticketId: found.id, alreadySent: true });

    let ticketId, callbackUrl;
    if (found) {
      ticketId = found.id;
      callbackUrl = found.callback_url;
      await pool.query(
        `UPDATE tickets
            SET destination='kronara', forwarded_at=NULL, forwarded_by=NULL, stale_at=NULL,
                status='open', escalated_at=NOW(), escalated_by=$2, escalate_note=$3, updated_at=NOW()
          WHERE id=$1`, [ticketId, by, e.note || null]);
      await pool.query(
        `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
         VALUES ($1,'note',$2,$3,$4,'app')`, [ticketId, by, e.escalatedByEmail, text]);
    } else {
      ticketId = uuidv4();
      callbackUrl = e.callbackUrl || null;
      await pool.query(
        `INSERT INTO tickets (id, app_id, external_id, tenant_id, from_email, from_name, type, subject, spawn, spawn_name,
                              callback_url, page_context, destination, escalated_at, escalated_by, escalate_note)
         VALUES ($1,$2,$3,$4,$5,$6,'message',$7,$8,$9,$10,$11,'kronara',NOW(),$12,$13)`,
        [ticketId, req.app.id, e.externalId, e.tenantId, e.escalatedByEmail, e.escalatedByName || null, e.subject,
         e.spawn || null, e.spawnName || null, callbackUrl, JSON.stringify({ escalatedFrom: e.source }), by, e.note || null]);
      await pool.query(
        `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
         VALUES ($1,'user',$2,$3,$4,'app')`, [ticketId, by, e.escalatedByEmail, text]);
    }

    res.json({ ok: true, ticketId });

    const studio = e.spawnName || e.spawn || (found && (found.spawn_name || found.spawn)) || req.app.name;
    pushToAdmins('⬆ From ' + studio + ' staff', by + ': ' + (e.note || e.subject), '/', 'ticket', callbackUrl);
    const h = v => String(v == null ? '' : v).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${studio}] Sent up by their staff: ${e.subject}`,
      html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
        <div style="background:#6366f1;color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
          <strong>${h(studio)}</strong> sent a ticket up to Kronara support
        </div>
        <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
          <div style="white-space:pre-wrap;">${h(text).slice(0, 8000)}</div>
          <p style="margin-top:16px;"><a href="${dashboardLinkUrl()}" style="display:inline-block;background:#6366f1;color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;">Open the dashboard</a></p>
        </div></div>`,
      replyTo: e.escalatedByEmail
    }).catch(() => {});
  } catch (err) {
    console.error('[hooks/escalate]', err.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── A studio has not answered one of its own tickets ───────────────────────
//
// Letting people send a request straight to their studio takes one person out
// of the middle of every question. It also gives up the guarantee that made
// central routing worth it: that somebody definitely saw it. A studio that
// stops reading its queue now fails silently, and the person waits.
//
// This is where that guarantee comes back, and the shape of it is the point:
// not "read every studio's queue to check they are keeping up" — which is the
// same bottleneck, just moved — but "be told when one goes quiet". The ticket
// stays theirs; it is only surfaced here so somebody can chase it or take it.
//
// The spawn decides what counts as quiet and calls this once per ticket.
app.post('/api/hooks/ticketStale', requireApiKey, async (req, res) => {
  try {
    const { externalId, days, spawn, spawnName, subject, fromName } = req.body || {};
    if (!externalId) return res.json({ ok: false, reason: 'Missing externalId' });

    const q = await pool.query(
      `SELECT t.*, a.name AS app_name FROM tickets t LEFT JOIN apps a ON a.id=t.app_id
        WHERE t.external_id=$1 AND t.app_id=$2`, [externalId, req.app.id]);
    if (!q.rows.length) return res.json({ ok: false, reason: 'Ticket not found' });
    const t = q.rows[0];

    // Already flagged, or someone here already pulled it back. Answering ok
    // either way keeps the spawn from retrying it every night.
    if (t.stale_at || t.destination !== 'studio') {
      return res.json({ ok: true, alreadyFlagged: true });
    }

    await pool.query(`UPDATE tickets SET stale_at=NOW(), updated_at=NOW() WHERE id=$1`, [t.id]);
    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'note','Support','',$2,'dashboard')`,
      [t.id, 'No reply from the studio after ' + (days || '?') + ' days.']
    ).catch(() => {});

    res.json({ ok: true });

    const who = spawnName || spawn || t.spawn_name || t.spawn || 'A studio';
    // Worth interrupting for: somebody has been waiting with nobody on it.
    pushToAdmins(
      '⏳ No reply · ' + who,
      (fromName || t.from_name || t.from_email || 'Someone') + ' has waited ' +
        (days || 'several') + ' days: ' + (subject || t.subject || 'a support request'),
      '/', 'ticket', t.callback_url
    );
    sendInboxMail({
      to: process.env.ADMIN_EMAIL,
      subject: `[${t.app_name || 'Support'}] Unanswered at ${who}: ${subject || t.subject || '(no subject)'}`,
      html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
        <div style="background:#b45309;color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
          <strong>${who}</strong> — a request has gone unanswered
        </div>
        <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
          <p><strong>${fromName || t.from_name || t.from_email || 'Someone'}</strong> sent this to their studio
             ${days ? days + ' days ago' : 'a while ago'} and nobody there has replied.</p>
          <p><strong>Subject:</strong> ${subject || t.subject || '(none)'}</p>
          <p>It is still theirs — this is only so it does not sit unnoticed. Chase them, or take it on.</p>
          <p style="margin-top:16px;"><a href="${dashboardLinkUrl()}" style="display:inline-block;background:#b45309;color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;">Open the dashboard</a></p>
        </div></div>`
    });
  } catch (e) {
    console.error('[hooks/ticketStale]', e);
    res.json({ ok: false, reason: 'SERVER ERROR: ' + e.message });
  }
});

// ── Kronara app directory: a spawn announcing itself ───────────────────────
// Called by every spawn on boot and every 6h after (announceTenantToDirectory
// in the tenant's server.js). The repeat is what makes the directory
// self-healing: a restore here, or a studio changing domain, recovers on its
// own instead of needing every spawn redeployed by hand.
app.post('/api/hooks/registerTenant', requireApiKey, async (req, res) => {
  try {
    const b = req.body || {};
    const slug = String(b.code || b.spawn || '').trim().toLowerCase();
    const name = String(b.name || '').trim();
    const baseUrl = String(b.baseUrl || '').trim().replace(/\/+$/, '');

    if (!slug || !name || !baseUrl) {
      return res.status(400).json({ ok: false, reason: 'code, name and baseUrl are required' });
    }
    // A directory entry is a URL the app will navigate to — never let a spawn
    // register a non-https target.
    if (!/^https:\/\/[^\s/]+\.[^\s/]+/i.test(baseUrl)) {
      return res.status(400).json({ ok: false, reason: 'baseUrl must be https' });
    }

    const vals = {
      name,
      member_name: String(b.memberName || '').trim() || null,
      base_url: baseUrl,
      member_url: String(b.memberUrl || '').trim().replace(/\/+$/, '') || null,
      logo_url: String(b.logoUrl || '').trim() || null,
      brand_color: String(b.brandColor || '').trim() || null,
      build: String(b.build || '').trim() || null,
    };

    // Match on slug. Not ON CONFLICT: `slug` has no unique constraint and this
    // table predates the directory, so existing rows can't be assumed clean.
    // This runs once per spawn per 6h — the extra round trip costs nothing.
    const existing = await pool.query(
      `SELECT id FROM tenants WHERE LOWER(slug)=$1 ORDER BY id LIMIT 1`, [slug]
    );

    if (existing.rows.length) {
      // NOTE: `listed` is intentionally absent — that's the operator's switch,
      // and a spawn re-announcing itself must not silently un-hide it.
      await pool.query(
        `UPDATE tenants SET name=$1, member_name=$2, base_url=$3, member_url=$4,
                            logo_url=$5, brand_color=$6, build=$7, last_seen_at=NOW()
          WHERE id=$8`,
        [vals.name, vals.member_name, vals.base_url, vals.member_url,
         vals.logo_url, vals.brand_color, vals.build, existing.rows[0].id]
      );
    } else {
      await pool.query(
        `INSERT INTO tenants (app_id, name, slug, member_name, base_url, member_url,
                              logo_url, brand_color, build, last_seen_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())`,
        [(req.app && req.app.id) || null, vals.name, slug, vals.member_name, vals.base_url,
         vals.member_url, vals.logo_url, vals.brand_color, vals.build]
      );
      console.log(`[directory] New spawn registered: ${slug} -> ${baseUrl}`);
    }

    res.json({ ok: true });
  } catch(e) {
    console.error('[hooks/registerTenant]', e);
    res.status(500).json({ ok: false, reason: 'Server error' });
  }
});

// Get tickets for a user (called by source app to show "My Tickets")
app.get('/api/hooks/tickets', requireApiKey, async (req, res) => {
  try {
    const { email } = req.query;
    if (!email) return res.json({ ok: false, reason: 'email required' });

    const result = await pool.query(
      `SELECT t.id, t.subject, t.type, t.status, t.priority, t.created_at, t.updated_at,
              (SELECT COUNT(*) FROM ticket_messages m WHERE m.ticket_id=t.id AND m.sender_type='admin') as reply_count
       FROM tickets t
       WHERE t.app_id=$1 AND t.from_email=$2
       ORDER BY t.updated_at DESC
       LIMIT 50`,
      [req.app.id, email]
    );

    res.json({ ok: true, tickets: result.rows });
  } catch(e) {
    console.error('[hooks/tickets]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Get messages for a specific ticket (called by source app)
app.get('/api/hooks/ticket/:id/messages', requireApiKey, async (req, res) => {
  try {
    const { id } = req.params;
    const ticket = await pool.query('SELECT * FROM tickets WHERE id=$1 AND app_id=$2', [id, req.app.id]);
    if (ticket.rows.length === 0) return res.json({ ok: false, reason: 'Ticket not found' });

    const messages = await pool.query(
      `SELECT id, sender_type, sender_name, body, source, image_url, created_at
       FROM ticket_messages WHERE ticket_id=$1 ORDER BY created_at ASC`,
      [id]
    );

    res.json({ ok: true, ticket: ticket.rows[0], messages: messages.rows });
  } catch(e) {
    console.error('[hooks/messages]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Admin Dashboard Routes ──────────────────────────────────────────

// List all tickets
// Which business a ticket came from (Jud, 2026-12-29: "filter by staging or
// aradia or demo"). The App filter only knows the apps that send tickets in
// (Kronara Build, Aradia Time), and every business shares one of those, so the
// business is read off the ticket itself.
//
// Keyed on the host of the spawn's own URL (callback_url), NOT the spawn slug:
// the slug comes from the spawn's own tenants table, and staging, Aradia and
// the demos were all copied from one database, so they all send the same slug
// and the first version of this filter showed one entry for everything. The
// name is no key either, since a business can rename itself. A ticket with no
// URL (very old spawns) falls back to its name, then its slug.
const TICKET_BUSINESS_SQL = `COALESCE(${HOST_SQL('t.callback_url')}, NULLIF(t.spawn_name,''), NULLIF(t.spawn,''))`;

// The businesses that have tickets, for the Inbox's Business filter. A teammate
// limited to some businesses only sees those.
app.get('/api/tickets/businesses', requireAdmin, async (req, res) => {
  try {
    const params = [];
    let scopeSql = '';
    const scope = bridgeScope(req);
    if (scope) { scopeSql = `AND ${HOST_SQL('t.callback_url')} = ANY($1)`; params.push(scope); }
    const r = await pool.query(
      // Named by the business's most recent name, so a rename shows the new one.
      `SELECT ${TICKET_BUSINESS_SQL} AS key,
              COALESCE((array_agg(t.spawn_name ORDER BY t.created_at DESC)
                          FILTER (WHERE NULLIF(t.spawn_name,'') IS NOT NULL))[1],
                       ${TICKET_BUSINESS_SQL}) AS name,
              COUNT(*)::int AS count
       FROM tickets t
       WHERE ${TICKET_BUSINESS_SQL} IS NOT NULL ${scopeSql}
       GROUP BY 1`,
      params
    );
    // A staging copy can carry the real business's name: tell them apart by address.
    const seen = {};
    r.rows.forEach(b => { const k = String(b.name).toLowerCase(); seen[k] = (seen[k] || 0) + 1; });
    r.rows.forEach(b => { if (seen[String(b.name).toLowerCase()] > 1 && b.key !== b.name) b.name = b.name + ' (' + b.key + ')'; });
    r.rows.sort((a, b) => String(a.name).localeCompare(String(b.name), undefined, { sensitivity: 'base' }));
    res.json({ ok: true, businesses: r.rows });
  } catch(e) {
    console.error('[tickets/businesses]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.get('/api/tickets', requireAdmin, async (req, res) => {
  try {
    const { status, app: appSlug, type, search, queue, business } = req.query;

    let where = [];
    let params = [];
    let idx = 1;

    // 'active' means anything still needing you: open, or replied-to and
    // waiting on them. Replying flips a ticket open -> in_progress, so a plain
    // status=open view drops a ticket the instant you answer it — which was
    // survivable when this was a second copy of the tickets and is not now that
    // it is the only place they live.
    if (status === 'active') {
      where.push(`t.status IN ('open','in_progress')`);
    } else if (status && status !== 'all') {
      where.push(`t.status=$${idx++}`);
      params.push(status);
    }
    // Whose problem it is, which is a different question from its status.
    //
    // 'mine'   — actually mine to answer: not passed down, not a studio's own.
    //            A studio ticket that has gone quiet joins this, because
    //            chasing it IS mine even though answering it is not.
    // 'studio' — with a studio, however it got there. Passed down by me and
    //            addressed to them directly are deliberately one section: how
    //            it arrived matters far less than whose turn it is.
    if (queue === 'mine') {
      where.push(`t.forwarded_at IS NULL
                  AND (t.destination IS DISTINCT FROM 'studio' OR t.stale_at IS NOT NULL)`);
    } else if (queue === 'studio') {
      where.push(`(t.forwarded_at IS NOT NULL OR t.destination='studio')`);
    }
    // Passed to me by a teammate.
    if (req.query.assigned === 'me') { where.push(`t.assigned_admin_id=$${idx++}`); params.push(req.admin.id); }
    if (appSlug && appSlug !== 'all') {
      where.push(`a.slug=$${idx++}`);
      params.push(appSlug);
    }
    if (business && business !== 'all') {
      where.push(`${TICKET_BUSINESS_SQL}=$${idx++}`);
      params.push(business);
    }
    if (type && type !== 'all') {
      where.push(`t.type=$${idx++}`);
      params.push(type);
    }
    if (search) {
      where.push(`(t.subject ILIKE $${idx} OR t.from_email ILIKE $${idx} OR t.from_name ILIKE $${idx})`);
      params.push(`%${search}%`);
      idx++;
    }
    const scope = bridgeScope(req);
    if (scope) { where.push(`${HOST_SQL('t.callback_url')} = ANY($${idx++})`); params.push(scope); }

    const whereClause = where.length > 0 ? 'WHERE ' + where.join(' AND ') : '';

    const result = await pool.query(
      `SELECT t.*, a.name as app_name, a.slug as app_slug, a.color as app_color,
              (SELECT COALESCE(NULLIF(u.chat_name,''), u.name, u.email) FROM admin_users u WHERE u.id=t.assigned_admin_id) as assigned_name,
              (SELECT COUNT(*) FROM ticket_messages m WHERE m.ticket_id=t.id) as message_count,
              (SELECT body FROM ticket_messages m WHERE m.ticket_id=t.id ORDER BY m.created_at ASC LIMIT 1) as first_message
       FROM tickets t
       LEFT JOIN apps a ON a.id = t.app_id
       ${whereClause}
       -- Most recent activity first, full stop. Grouping every 'open' ticket
       -- above every 'in_progress' one meant the ticket you just replied to
       -- sank below older untouched ones -- you answer something and it moves
       -- away from you. Whose turn it is shows on the row instead.
       ORDER BY t.updated_at DESC
       LIMIT 200`,
      params
    );

    res.json({ ok: true, tickets: result.rows });
  } catch(e) {
    console.error('[tickets]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Get single ticket with messages and notes
app.get('/api/tickets/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const ticket = await pool.query(
      `SELECT t.*, a.name as app_name, a.slug as app_slug, a.color as app_color,
              (SELECT COALESCE(NULLIF(u.chat_name,''), u.name, u.email) FROM admin_users u WHERE u.id=t.assigned_admin_id) as assigned_name
       FROM tickets t LEFT JOIN apps a ON a.id=t.app_id WHERE t.id=$1`,
      [id]
    );
    if (ticket.rows.length === 0) return res.json({ ok: false, reason: 'Not found' });

    const messages = await pool.query(
      'SELECT * FROM ticket_messages WHERE ticket_id=$1 ORDER BY created_at ASC', [id]
    );

    const notes = await pool.query(
      `SELECT n.*, u.name as admin_name FROM ticket_notes n
       LEFT JOIN admin_users u ON u.id=n.admin_id
       WHERE n.ticket_id=$1 ORDER BY n.created_at ASC`,
      [id]
    );

    res.json({ ok: true, ticket: ticket.rows[0], messages: messages.rows, notes: notes.rows });
  } catch(e) {
    console.error('[ticket]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Passing a ticket to a teammate (Jud, 2026-12-24) ──
// Who can take this ticket: everyone who can open the Inbox and this studio.
// Dashboard staff appear once they have opened the dashboard (that is when
// their account here is made).
async function ticketAssignees(ticket) {
  const host = hostOf(ticket.callback_url);
  const rows = (await pool.query(
    `SELECT id, email, COALESCE(NULLIF(chat_name,''), name, email) AS name, dashboard_pages, dashboard_hosts FROM admin_users ORDER BY 3`)).rows;
  return rows.filter(a => (a.dashboard_pages == null || String(a.dashboard_pages).split(',').includes('tickets'))
    && (a.dashboard_hosts == null || !host || String(a.dashboard_hosts).split(',').includes(host)))
    .map(a => ({ id: a.id, name: a.name, email: a.email }));
}
app.get('/api/tickets/:id/assignees', requireAdmin, async (req, res) => {
  try {
    const t = (await pool.query(`SELECT id, callback_url FROM tickets WHERE id=$1`, [req.params.id])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Not found' });
    res.json({ ok: true, people: await ticketAssignees(t), me: req.admin.id });
  } catch (e) { console.error('[assignees]', e); res.json({ ok: false, reason: 'Server error' }); }
});
app.post('/api/tickets/:id/assign', requireAdmin, async (req, res) => {
  try {
    const t = (await pool.query(`SELECT * FROM tickets WHERE id=$1`, [req.params.id])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Not found' });
    const to = req.body && req.body.adminId ? parseInt(req.body.adminId, 10) : null;
    const by = await chatNameOf(req.admin).catch(() => req.admin.name || req.admin.email);
    if (!to) {
      await pool.query(`UPDATE tickets SET assigned_admin_id=NULL, assigned_at=NULL, assigned_by=NULL WHERE id=$1`, [t.id]);
      if (t.assigned_admin_id) await pool.query(`INSERT INTO ticket_notes (ticket_id, admin_id, body) VALUES ($1,$2,$3)`, [t.id, req.admin.id, '👤 ' + by + ' took it off ' + ((await pool.query(`SELECT COALESCE(NULLIF(chat_name,''), name, email) n FROM admin_users WHERE id=$1`, [t.assigned_admin_id])).rows[0] || { n: 'them' }).n + '.']);
      return res.json({ ok: true, assigned: null });
    }
    const who = (await ticketAssignees(t)).find(p => p.id === to);
    if (!who) return res.json({ ok: false, reason: "They can't open this ticket. Give them the Inbox (and this business) on the Team page first." });
    if (t.assigned_admin_id === to) return res.json({ ok: true, assigned: who, same: true });
    await pool.query(`UPDATE tickets SET assigned_admin_id=$2, assigned_at=NOW(), assigned_by=$3 WHERE id=$1`, [t.id, to, by]);
    const note = String((req.body && req.body.note) || '').trim().slice(0, 1000);
    await pool.query(`INSERT INTO ticket_notes (ticket_id, admin_id, body) VALUES ($1,$2,$3)`,
      [t.id, req.admin.id, '👤 ' + by + ' passed this to ' + who.name + (note ? ': ' + note : '.')]);
    if (to !== req.admin.id) pushToAdmin(to, '👤 ' + by + ' passed you a ticket', (t.subject || 'A ticket') + (note ? ' · ' + note : ''), '/#tickets', 'assigned').catch(() => {});
    if (to !== req.admin.id) emailAssignee(to, by, t, note).catch(() => {});
    res.json({ ok: true, assigned: who });
  } catch (e) { console.error('[assign]', e); res.json({ ok: false, reason: 'Server error' }); }
});
// "Email me when a ticket is passed to me" (off unless they turn it on).
async function emailAssignee(adminId, by, t, note) {
  const p = (await pool.query(`SELECT email, COALESCE(email_assigned, FALSE) AS wants FROM admin_users WHERE id=$1`, [adminId])).rows[0];
  if (!p || !p.wants || !p.email) return false;
  const e = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  return sendMail({
    to: p.email,
    subject: `${by} passed you a ticket: ${t.subject || '(no subject)'}`,
    html: `<div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
      <p><strong>${e(by)}</strong> passed you a ticket${t.spawn_name || t.spawn ? ' from <strong>' + e(t.spawn_name || t.spawn) + '</strong>' : ''}.</p>
      <p><strong>Subject:</strong> ${e(t.subject || '(none)')}</p>
      ${note ? `<div style="white-space:pre-wrap;background:#f8fafc;padding:12px;border-radius:6px;">${e(note)}</div>` : ''}
      <p style="margin-top:16px;"><a href="${dashboardLinkUrl()}" style="display:inline-block;background:#6366f1;color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;">Open the dashboard</a></p>
    </div>`
  });
}

// One person's devices, if their switch for this category is on.
async function pushToAdmin(adminId, title, body, url, category) {
  if (!PUSH_READY) return;
  const col = { assigned: 'push_assigned' }[category];
  const subs = (await pool.query(
    `SELECT s.* FROM push_subscriptions s JOIN admin_users a ON a.id=s.admin_id
      WHERE s.admin_id=$1 ${col ? `AND COALESCE(a.${col}, TRUE) = TRUE` : ''}`, [adminId])).rows;
  await Promise.all(subs.map(async (s) => {
    try {
      await webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
        JSON.stringify({ title, body: String(body || '').slice(0, 180), url: url || '/', category: category || null }));
      await pool.query(`UPDATE push_subscriptions SET last_ok = NOW() WHERE id = $1`, [s.id]).catch(() => {});
    } catch (err) {
      const code = err && err.statusCode;
      if (code === 404 || code === 410 || code === 403) await pool.query(`DELETE FROM push_subscriptions WHERE id = $1`, [s.id]).catch(() => {});
    }
  }));
}

// ── ✨ Reply for me (Jud, 2026-12-24) ──
// The studio the ticket came from writes the draft: it has the thread, Kora's
// help topics and its own setup (aradia-time /api/hooks/supportDraft). The
// draft comes back to the reply box only; nothing is sent or stored here.
async function draftReply(req, res, chat) {
  try {
    const t = (await pool.query(
      `SELECT t.*, a.api_key AS app_api_key, a.callback_url AS app_callback_url FROM tickets t LEFT JOIN apps a ON a.id=t.app_id WHERE t.id=$1`,
      [req.params.id])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Not found' });
    const base = t.callback_url || t.app_callback_url;
    if (!base || !t.external_id || !t.app_api_key) return res.json({ ok: false, reason: "This ticket didn't come from a studio app, so there's nothing to draft from." });
    const supportName = await chatNameOf(req.admin).catch(() => req.admin.name || '');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 45000);
    let j = null;
    try {
      const r = await fetch(base.replace(/\/$/, '') + '/api/hooks/supportDraft', {
        method: 'POST', signal: ctl.signal,
        headers: { 'Content-Type': 'application/json', 'X-API-Key': t.app_api_key },
        body: JSON.stringify({ externalId: t.external_id, chat: !!chat, supportName }),
      });
      j = await r.json().catch(() => null);
      if (r.status === 404 || (j == null && !r.ok)) return res.json({ ok: false, reason: "That studio's app doesn't have Reply for me yet. It arrives with its next update." });
    } finally { clearTimeout(timer); }
    if (!j || !j.ok) return res.json({ ok: false, reason: (j && j.reason) || "Couldn't get a draft. Try again." });
    res.json({ ok: true, draft: String(j.draft || '') });
  } catch (e) {
    res.json({ ok: false, reason: e.name === 'AbortError' ? 'The studio took too long to answer. Try again.' : "Couldn't get a draft: " + e.message });
  }
}
app.post('/api/tickets/:id/draft', requireAdmin, (req, res) => draftReply(req, res, false));
app.post('/api/livechat/:id/draft', requireAdmin, (req, res) => draftReply(req, res, true));

// Admin replies to a ticket
app.post('/api/tickets/:id/reply', requireAdmin, (req, res) => adminReply(req, res));
async function adminReply(req, res) {
  try {
    const { body, imageUrl, imageUrls } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });
    const shots = normalizeImageUrls(imageUrls && imageUrls.length ? imageUrls : imageUrl);
    res.json(await postAdminMessage(req.params.id, req.admin, body, shots));
  } catch(e) {
    console.error('[reply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
}

// The name people see on a reply: the name set on the dashboard's My profile
// for Kronara support (2026-12-31), else their own "name in chats" (set on the
// Live chat page, 2026-12-16), else their profile or account name.
async function dashSupportName(email) {
  const r = (await pool.query(`SELECT support_name, name FROM agent_profiles WHERE LOWER(email)=LOWER($1)`, [email || '']).catch(() => ({ rows: [] }))).rows[0];
  return { support: (r && String(r.support_name || '').trim()) || '', profile: (r && String(r.name || '').trim()) || '' };
}
// The support person's dashboard profile photo, as a link the studio's app can
// show beside their reply (Jud 2026-12-31). '' when they have no photo.
async function supportPhotoUrl(email) {
  const r = (await pool.query(`SELECT EXTRACT(EPOCH FROM updated_at)::bigint AS v FROM agent_profiles WHERE LOWER(email)=LOWER($1) AND photo <> ''`, [email || '']).catch(() => ({ rows: [] }))).rows[0];
  return r ? uptimeSelfUrl() + '/agent-photo/' + require('./lib/kicketSupport').photoId(email) + '?v=' + r.v : '';
}
async function chatNameOf(admin) {
  const r = (await pool.query(`SELECT chat_name, name, email FROM admin_users WHERE id=$1`, [admin.id]).catch(() => ({ rows: [] }))).rows[0];
  const dn = await dashSupportName((r && r.email) || admin.email);
  return dn.support || (r && String(r.chat_name || '').trim()) || dn.profile || admin.name || (r && r.name) || admin.email || 'Support';
}

// One reply from a support person: stored here, and sent back into the app it
// came from (where it lands in their Kora chat or Support thread).
async function postAdminMessage(id, admin, body, shots) {
    shots = shots || [];
    const shot = shots[0] || null; // legacy single-column compat
    const sender = await chatNameOf(admin);
    const senderPhoto = await supportPhotoUrl(admin.email).catch(() => '');

    const ticket = await pool.query(
      'SELECT t.*, a.name as app_name, a.color as app_color, a.api_key as app_api_key, a.callback_url as app_callback_url FROM tickets t LEFT JOIN apps a ON a.id=t.app_id WHERE t.id=$1',
      [id]
    );
    if (ticket.rows.length === 0) return { ok: false, reason: 'Not found' };

    const t = ticket.rows[0];

    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source, image_url, image_urls)
       VALUES ($1,'admin',$2,$3,$4,'dashboard',$5,$6)`,
      [id, sender, admin.email, body, shot, shots.length ? shots : null]
    );

    // Update status to in_progress if it was open
    if (t.status === 'open') {
      await pool.query(`UPDATE tickets SET status='in_progress', updated_at=NOW() WHERE id=$1`, [id]);
    } else {
      await pool.query(`UPDATE tickets SET updated_at=NOW() WHERE id=$1`, [id]);
    }

    // Prefer per-ticket callback URL (the exact spawn this ticket came from);
    // fall back to the app-level one. This is what makes new spawns work
    // automatically without per-spawn dashboard config.
    const callbackBase = t.callback_url || t.app_callback_url;
    const willCallback = !!(callbackBase && t.external_id && t.app_api_key);

    // Push the reply back into the source app so it lands in the user's in-app
    // thread and fires their notifications (push + email, respecting their prefs).
    if (willCallback) {
      fetch(callbackBase.replace(/\/$/, '') + '/api/hooks/ticketReply', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': t.app_api_key },
        body: JSON.stringify({
          externalId: t.external_id,
          body,
          imageUrl: shot,
          imageUrls: shots,
          senderName: sender,
          senderEmail: admin.email || '',
          senderPhoto
        })
      }).catch(err => console.error('[reply→app callback]', err.message));
    }

    // Only send the dashboard's own email when the source app WON'T (no callback) —
    // avoids the user getting two emails for one reply.
    if (!willCallback) {
      sendMail({
        to: t.from_email,
        subject: `Re: ${t.subject || 'Your support request'} — ${t.app_name || 'Support'}`,
        html: `
          <div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
            <div style="background:${t.app_color || '#6366f1'};color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
              <strong>${t.app_name || 'Support'}</strong> — Reply to your ticket
            </div>
            <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
              <p>Hi ${t.from_name || 'there'},</p>
              <div style="white-space:pre-wrap;margin:16px 0;padding:16px;background:#f9fafb;border-radius:6px;">${body}</div>
              ${shots.map(s => `<img src="${s}" alt="screenshot" style="max-width:100%;border-radius:6px;border:1px solid #e5e7eb;margin-bottom:16px;">`).join('')}
              <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
              <p style="color:#6b7280;font-size:14px;">Simply reply to this email to respond.</p>
            </div>
          </div>
        `,
        replyTo: process.env.ADMIN_EMAIL
      });
    }

    return { ok: true };
}

// ── Live chat (2026-12-16) ───────────────────────────────────────────
// See lib/liveChat.js. Everything here is about tickets that came from a
// staff member's Kora chat (live_at set), still with us (not passed to the
// studio), and not ended.
const liveChat = require('./lib/liveChat');
const LIVE_SQL = `t.live_at IS NOT NULL AND t.live_ended_at IS NULL AND t.forwarded_at IS NULL
                  AND t.status IN ('open','in_progress') AND t.updated_at > NOW() - INTERVAL '${liveChat.LIVE_HOURS} hours'`;

// The people taking chats right now, for this studio's address.
async function liveChatAnswerers(studioUrl) {
  const rows = (await pool.query(
    `SELECT p.admin_id, p.status, p.last_seen, a.name, a.email, a.dashboard_hosts, a.dashboard_pages
       FROM live_chat_presence p JOIN admin_users a ON a.id = p.admin_id
      WHERE p.status = 'online'`)).rows;
  const host = studioUrl ? hostOf(studioUrl) : '';
  const now = Date.now();
  return rows.filter(r => liveChat.isOnline(r, now, host) && liveChat.canTakeChats(r.dashboard_pages));
}

// The staff member wrote again in a live chat: buzz whoever answered it last,
// or, before anyone has, everyone taking chats. Only while it is live; an old
// ticket's reply is the Inbox's business, as before.
async function pushLiveChatMessage(ticket, who, body) {
  try {
    if (!PUSH_READY || !ticket || !ticket.live_at || ticket.live_ended_at || ticket.forwarded_at) return;
    const last = (await pool.query(
      `SELECT a.id FROM ticket_messages m JOIN admin_users a ON LOWER(a.email)=LOWER(m.sender_email)
        WHERE m.ticket_id=$1 AND m.sender_type='admin' ORDER BY m.created_at DESC LIMIT 1`, [ticket.id])).rows[0];
    const ids = last ? [last.id] : (await liveChatAnswerers(ticket.callback_url)).map(r => r.admin_id);
    if (!ids.length) return;
    // Their "someone replies" switch and "All inbox alerts off" apply here too.
    const subs = (await pool.query(
      `SELECT s.* FROM push_subscriptions s JOIN admin_users a ON a.id = s.admin_id
        WHERE s.admin_id = ANY($1) AND ${inboxAlerts.pushPrefSql('reply', 'a')}`, [ids])).rows;
    await Promise.all(subs.map(s => webpush.sendNotification(
      { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
      JSON.stringify({ title: '💬 ' + (who || 'Live chat'), body: String(body || '').slice(0, 180), url: '/#livechat', category: 'reply' })
    ).catch(err => console.error('[live chat] push failed:', err && (err.statusCode || err.message)))));
  } catch (e) { console.error('[live chat] push:', e.message); }
}

// A studio app asks: is anyone at Kronara taking chats right now? Kora uses the
// answer to tell the staff member what to expect.
app.post('/api/hooks/liveChatStatus', requireApiKey, async (req, res) => {
  try {
    const on = await liveChatAnswerers(req.body && req.body.callbackUrl);
    res.json({ ok: true, online: on.length > 0, count: on.length });
  } catch (e) {
    console.error('[hooks/liveChatStatus]', e.message);
    res.json({ ok: false, online: false });
  }
});

// The Live chat page: open chats, my status, and who else is on. Calling it is
// also the page checking in, which is what keeps someone Online.
app.get('/api/livechat', requireAdmin, async (req, res) => {
  try {
    const me = (await pool.query(
      `UPDATE live_chat_presence SET last_seen=NOW() WHERE admin_id=$1 RETURNING status`, [req.admin.id])).rows[0];
    const scope = bridgeScope(req);
    const params = [];
    let where = LIVE_SQL;
    if (scope) { params.push(scope); where += ` AND ${HOST_SQL('t.callback_url')} = ANY($1)`; }
    const chats = (await pool.query(
      `SELECT t.id, t.subject, t.from_name, t.from_email, t.spawn_name, t.spawn, t.status, t.live_at, t.updated_at,
              a.name AS app_name,
              lm.sender_type AS last_from, lm.sender_name AS last_name, lm.body AS last_body, lm.created_at AS last_at
         FROM tickets t LEFT JOIN apps a ON a.id = t.app_id
         LEFT JOIN LATERAL (SELECT sender_type, sender_name, body, created_at FROM ticket_messages m
                             WHERE m.ticket_id = t.id ORDER BY m.created_at DESC LIMIT 1) lm ON TRUE
        WHERE ${where}
        ORDER BY t.updated_at DESC LIMIT 50`, params)).rows;
    const now = Date.now();
    const team = (await pool.query(
      `SELECT p.status, p.last_seen, a.id, a.name, a.email FROM live_chat_presence p
         JOIN admin_users a ON a.id = p.admin_id WHERE p.status <> 'offline'`)).rows
      .filter(r => now - new Date(r.last_seen).getTime() <= liveChat.PRESENCE_SEC * 1000)
      .map(r => ({ name: r.name || r.email, status: r.status, me: r.id === req.admin.id }));
    const mine = (await pool.query(`SELECT chat_name, name, email FROM admin_users WHERE id=$1`, [req.admin.id])).rows[0] || {};
    const dn = await dashSupportName(mine.email || req.admin.email);
    res.json({ ok: true, status: (me && me.status) || 'offline', chats, team,
      chatName: mine.chat_name || '', accountName: dn.profile || mine.name || req.admin.name || '', dashName: dn.support });
  } catch (e) {
    console.error('[livechat]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Your name in chats: what staff see on your replies (blank = your account name).
app.post('/api/livechat/name', requireAdmin, async (req, res) => {
  try {
    const v = String((req.body && req.body.name) || '').replace(/\s+/g, ' ').trim().slice(0, 40);
    await pool.query(`UPDATE admin_users SET chat_name=$2 WHERE id=$1`, [req.admin.id, v || null]);
    res.json({ ok: true, chatName: v, shownAs: v || req.admin.name || req.admin.email });
  } catch (e) {
    console.error('[livechat/name]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/livechat/presence', requireAdmin, async (req, res) => {
  try {
    const status = liveChat.cleanStatus(req.body && req.body.status);
    if (!status) return res.json({ ok: false, reason: 'Status is online, away or offline.' });
    await pool.query(
      `INSERT INTO live_chat_presence (admin_id, status, last_seen) VALUES ($1,$2,NOW())
       ON CONFLICT (admin_id) DO UPDATE SET status=EXCLUDED.status, last_seen=NOW()`, [req.admin.id, status]);
    res.json({ ok: true, status });
  } catch (e) {
    console.error('[livechat/presence]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// One chat, for the open window. ?since= returns only newer messages.
app.use('/api/livechat/:id', scopeGuard(req => ({ sql: `SELECT ${HOST_SQL('callback_url')} h1 FROM tickets WHERE id=$1`, params: [req.params.id] })));
// The Live chat page answers with the same reply as the Inbox: it lands in the
// staff member's Kora chat the same way. (After the guard above, so the studio
// limit applies.)
app.post('/api/livechat/:id/reply', requireAdmin, (req, res) => adminReply(req, res));
app.get('/api/livechat/:id', requireAdmin, async (req, res) => {
  try {
    const t = (await pool.query(
      `SELECT t.*, a.name AS app_name FROM tickets t LEFT JOIN apps a ON a.id=t.app_id WHERE t.id=$1`, [req.params.id])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Not found' });
    const since = req.query.since ? new Date(String(req.query.since)) : null;
    const msgs = (await pool.query(
      `SELECT id, sender_type, sender_name, body, image_url, image_urls, source, created_at FROM ticket_messages
        WHERE ticket_id=$1 AND ($2::timestamptz IS NULL OR created_at > $2) ORDER BY created_at ASC`,
      [t.id, since && !isNaN(since) ? since.toISOString() : null])).rows;
    res.json({ ok: true, chat: {
      id: t.id, subject: t.subject, from_name: t.from_name, from_email: t.from_email,
      studio: t.spawn_name || t.spawn || t.app_name || '', status: t.status,
      live: !!(t.live_at && !t.live_ended_at && !t.forwarded_at), page_context: t.page_context,
      screen: t.screen_share_id && t.screen_share_at && Date.now() - new Date(t.screen_share_at).getTime() < 65 * 60 * 1000
        ? { id: t.screen_share_id, status: t.screen_share_status || 'live' } : null,
    }, messages: msgs });
  } catch (e) {
    console.error('[livechat/:id]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Done talking. The ticket stays in the Inbox as it was; it just leaves this page.
// Ending it tells the staff member, in their Kora chat (Jud, 2026-12-16).
const LIVE_END_TEXT = "This chat has ended. Thanks for chatting! If you need anything else, write here and Kronara support will get back to you.";
app.post('/api/livechat/:id/end', requireAdmin, async (req, res) => {
  try {
    const r = await pool.query(`UPDATE tickets SET live_ended_at=NOW() WHERE id=$1 AND live_at IS NOT NULL AND live_ended_at IS NULL RETURNING id`, [req.params.id]);
    if (r.rowCount > 0) await postAdminMessage(req.params.id, req.admin, LIVE_END_TEXT, []);
    res.json({ ok: true });
  } catch (e) {
    console.error('[livechat/end]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Screen sharing in a live chat (2026-12-16) ───────────────────────
// The staff member's app records their screen; it is kept on their studio's
// app, and we read it from there with the app's key (/api/hooks/ss* on the
// studio side). Nothing of it is stored here.
app.post('/api/hooks/ticketScreenShare', requireApiKey, async (req, res) => {
  try {
    const { externalId, shareId, status, sharerName } = req.body || {};
    if (!externalId || !shareId) return res.json({ ok: false, reason: 'externalId and shareId required' });
    const st = ['live', 'ended', 'declined'].includes(status) ? status : 'live';
    const t = (await pool.query(
      `UPDATE tickets SET screen_share_id=$3, screen_share_status=$4, screen_share_at=NOW()
        WHERE external_id=$1 AND app_id=$2 RETURNING *`, [String(externalId), req.app.id, parseInt(shareId, 10) || 0, st])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Ticket not found' });
    res.json({ ok: true });
    if (st === 'live') pushLiveChatMessage(t, '🖥 ' + (sharerName || t.from_name || 'They'), 'is sharing their screen. Open the chat and tap Watch screen.');
  } catch (e) {
    console.error('[hooks/ticketScreenShare]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});
app.post('/api/livechat/:id/screen/:action', requireAdmin, async (req, res) => {
  try {
    // rtc / ice: 🎙 Talk, a voice call during the share (2026-12-23); the call
    // itself goes browser to browser, only its set-up messages pass through.
    const action = { watch: 'ssWatch', point: 'ssPoint', stop: 'ssStop', ask: 'ssAsk', rtc: 'ssRtc', ice: 'ssIce' }[req.params.action];
    if (!action) return res.status(404).json({ ok: false, reason: 'Not found' });
    const t = (await pool.query(
      `SELECT t.*, a.api_key AS app_api_key, a.callback_url AS app_callback_url FROM tickets t LEFT JOIN apps a ON a.id=t.app_id WHERE t.id=$1`,
      [req.params.id])).rows[0];
    if (!t) return res.json({ ok: false, reason: 'Not found' });
    const base = t.callback_url || t.app_callback_url;
    if (!base || !t.external_id || !t.app_api_key) return res.json({ ok: false, reason: "This chat's app can't share screens." });
    const shareId = action === 'ssAsk' ? undefined : (parseInt(req.body && req.body.shareId, 10) || t.screen_share_id);
    if (action !== 'ssAsk' && !shareId) return res.json({ ok: false, reason: 'No screen is being shared in this chat.' });
    const name = await chatNameOf(req.admin);
    const r = await fetch(base.replace(/\/$/, '') + '/api/hooks/' + action, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': t.app_api_key },
      body: JSON.stringify({ ticketId: t.external_id, shareId, after: req.body && req.body.after,
        x: req.body && req.body.x, y: req.body && req.body.y, by: name, viewerName: name, byName: name + ' (Kronara support)',
        rtcAfter: req.body && req.body.rtcAfter, msgs: req.body && req.body.msgs }),
      signal: AbortSignal.timeout(10000),
    });
    const j = await r.json().catch(() => ({ ok: false, reason: "The studio's app didn't answer." }));
    if (action === 'ssAsk' && j && j.ok && j.share && j.share.id) {
      await pool.query(`UPDATE tickets SET screen_share_id=$2, screen_share_status=$3, screen_share_at=NOW() WHERE id=$1`,
        [t.id, j.share.id, j.share.status || 'asked']).catch(() => {});
    }
    res.json(j);
  } catch (e) {
    console.error('[livechat/screen]', e.message);
    res.json({ ok: false, reason: "Couldn't reach the studio's app." });
  }
});

// Add internal note
// Hand a ticket down to the studio's own admin.
//
// Every spawn now sends ALL support here rather than to its own admin panel,
// because most of it is about how the software works and only one person can
// answer that. But some of it isn't: "why was my timesheet flagged", "can you
// approve my late shift" are questions for that studio, and nobody here can
// answer them.
//
// So this is the release valve. Forwarding makes the ticket visible in that
// spawn's own support screen — which is otherwise empty by design — and the
// studio admin replies there. Their reply reaches the staff member through the
// same path a reply from here would.

// ── Push notifications for the dashboard ─────────────────────────────
//
// Support is answered here and nowhere else now, so "I didn't see it" is a
// real failure mode rather than an inconvenience. Email alone loses to a busy
// inbox; this is the same per-device Web Push setup the tenant apps use.
//
// Per device on purpose: one row per browser/phone, so enrolling a phone does
// not un-enrol a laptop, and losing a device does not take the others with it.
// Dead subscriptions are pruned when the push service rejects them — a
// subscription outlives the browser profile that made it, and without pruning
// the table fills with endpoints that will never deliver again.
const webpush = require('web-push');

const PUSH_READY = !!(process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY);
if (PUSH_READY) {
  webpush.setVapidDetails(
    'mailto:' + (process.env.ADMIN_EMAIL || 'support@example.com'),
    process.env.VAPID_PUBLIC_KEY,
    process.env.VAPID_PRIVATE_KEY
  );
} else {
  console.warn('[push] VAPID keys unset — push is off, email only.');
}

// Send to every device this admin has enrolled.
async function pushToAdmins(title, body, url, category, studioUrl) {
  if (!PUSH_READY) return;
  try {
    // Preference is per admin, per category. An admin with push off for a
    // category simply has no rows returned for it.
    // The category's own switch, plus "All inbox alerts off" for the Inbox's
    // categories (lib/inboxAlerts.js).
    const prefOk = inboxAlerts.pushPrefSql(category, 'a');
    // Dashboard staff only hear about what they can open.
    const need = { ticket: ['tickets', 'livechat'], reply: ['tickets', 'requests', 'livechat'], feature_request: ['requests'], uptime: ['uptime'], kora: ['korahealth'] }[category] || null;
    const pageOk = need
      ? `(a.dashboard_pages IS NULL OR string_to_array(a.dashboard_pages, ',') && ARRAY[${need.map(n => `'${n}'`).join(',')}]::text[])`
      : 'TRUE';
    // Staff limited to certain studios only hear about those studios.
    const host = studioUrl ? hostOf(studioUrl) : '';
    const hostOk = `(a.dashboard_hosts IS NULL OR $1 = ANY(string_to_array(a.dashboard_hosts, ',')))`;
    const q = `SELECT s.* FROM push_subscriptions s
                 JOIN admin_users a ON a.id = s.admin_id
                WHERE ${prefOk} AND ${pageOk} AND ${hostOk}`;
    const subs = (await pool.query(q, [host])).rows;
    await sendPush(subs, { title, body: String(body || '').slice(0, 180), url: url || '/', category: category || null });
  } catch (e) {
    console.error('[push]', e.message);
  }
}

// One payload to these devices; dead subscriptions are removed.
async function sendPush(subs, payload) {
    await Promise.all(subs.map(async (s) => {
      try {
        await webpush.sendNotification(
          { endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } },
          JSON.stringify(payload)
        );
        await pool.query(`UPDATE push_subscriptions SET last_ok = NOW() WHERE id = $1`, [s.id]).catch(() => {});
      } catch (err) {
        const code = err && err.statusCode;
        // 404/410 mean the subscription is gone for good; 403 means the VAPID
        // key no longer matches it. Keeping any of them just guarantees a
        // failure on every future send.
        if (code === 404 || code === 410 || code === 403) {
          await pool.query(`DELETE FROM push_subscriptions WHERE id = $1`, [s.id]).catch(() => {});
          console.log('[push] pruned a dead subscription (' + code + ')');
        } else {
          console.error('[push] send failed:', code || (err && err.message));
        }
      }
    }));
}

// Team chat on the Kronara dashboard (kronara-admin lib/teamChat.js) sends its
// message notifications through here, because this is where each person's
// phones are enrolled ("My phone alerts"). Server to server, bridge secret
// only. Goes to the named people only, each of whom can switch it off.
// Agent photos (Jud, 2026-12-31): the dashboard sends everyone's name, title
// and photo; support chats and replies show them. lib/agentProfiles.js.
require('./lib/agentProfiles').mount(app, { pool, bridgeTokenOk, requireAdmin });

app.post('/api/push/team-chat', async (req, res) => {
  if (!bridgeTokenOk(req.headers['x-bridge-token'])) return res.status(401).json({ ok: false, reason: 'Invalid bridge token' });
  const b = req.body || {};
  const emails = (Array.isArray(b.emails) ? b.emails : []).map(e => String(e || '').trim().toLowerCase()).filter(e => /^[^\s@]+@[^\s@]+$/.test(e)).slice(0, 200);
  const convo = /^[0-9a-f-]{36}$/i.test(String(b.convo || '')) ? String(b.convo) : '';
  // Team board assignments and idea comments use this too (Jud, 2026-12-30): the
  // dashboard page a tap opens. Anything else opens Team chat as before.
  // Reminders too (Jud, 2026-12-31): each person's own reminder at its time.
  const tab = ['teamboard', 'ideas', 'reminders'].includes(String(b.tab || '')) ? String(b.tab) : '';
  if (!emails.length || !b.title) return res.status(400).json({ ok: false, reason: 'emails and title are needed' });
  if (!PUSH_READY) return res.json({ ok: true, sent: 0, reason: 'Push is not configured on the server.' });
  try {
    const subs = (await pool.query(
      `SELECT s.* FROM push_subscriptions s JOIN admin_users a ON a.id = s.admin_id
        WHERE LOWER(a.email) = ANY($1::text[]) AND ${tab === 'reminders' ? 'COALESCE(a.push_reminders, TRUE) = TRUE' : 'COALESCE(a.push_chat, TRUE) = TRUE'}`, [emails])).rows;
    await sendPush(subs, { title: String(b.title).slice(0, 100), body: String(b.body || '').slice(0, 180), url: '/', category: 'chat', convo, tab });
    res.json({ ok: true, sent: subs.length });
  } catch (e) {
    console.error('[push team-chat]', e.message);
    res.status(500).json({ ok: false, reason: e.message });
  }
});

// The key the browser needs to subscribe. Public by definition.
app.get('/api/push/key', requireAdmin, (req, res) => {
  res.json({ ok: true, enabled: PUSH_READY, key: process.env.VAPID_PUBLIC_KEY || '' });
});

app.post('/api/push/subscribe', requireAdmin, async (req, res) => {
  try {
    const { endpoint, keys, label } = req.body || {};
    if (!endpoint || !keys || !keys.p256dh || !keys.auth) {
      return res.json({ ok: false, reason: 'Incomplete subscription.' });
    }
    // Endpoint is unique, so re-subscribing the same browser updates its row
    // rather than adding a duplicate that would double every notification.
    await pool.query(
      `INSERT INTO push_subscriptions (admin_id, endpoint, p256dh, auth, label)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (endpoint) DO UPDATE
         SET admin_id = EXCLUDED.admin_id, p256dh = EXCLUDED.p256dh,
             auth = EXCLUDED.auth, label = EXCLUDED.label, last_ok = NOW()`,
      [req.admin.id, endpoint, keys.p256dh, keys.auth, String(label || '').slice(0, 80)]
    );
    res.json({ ok: true });
  } catch (e) {
    console.error('[push subscribe]', e.message);
    res.json({ ok: false, reason: e.message });
  }
});

app.post('/api/push/unsubscribe', requireAdmin, async (req, res) => {
  try {
    const { endpoint, id } = req.body || {};
    if (id) await pool.query(`DELETE FROM push_subscriptions WHERE id=$1 AND admin_id=$2`, [id, req.admin.id]);
    else if (endpoint) await pool.query(`DELETE FROM push_subscriptions WHERE endpoint=$1`, [endpoint]);
    else return res.json({ ok: false, reason: 'Nothing named to remove.' });
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, reason: e.message });
  }
});

// The devices you are enrolled on, so a lost phone can be removed from the
// one you still have.
app.get('/api/push/devices', requireAdmin, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, label, created_at, last_ok FROM push_subscriptions WHERE admin_id=$1 ORDER BY created_at DESC`,
      [req.admin.id]);
    const a = await pool.query(
      `SELECT COALESCE(push_new_ticket,TRUE) AS push_new_ticket,
              COALESCE(push_user_reply,TRUE) AS push_user_reply,
              COALESCE(push_uptime,TRUE) AS push_uptime,
              COALESCE(push_kora,TRUE) AS push_kora,
              COALESCE(push_kicket,TRUE) AS push_kicket,
              COALESCE(push_chat,TRUE) AS push_chat,
              COALESCE(push_reminders,TRUE) AS push_reminders,
              COALESCE(push_assigned,TRUE) AS push_assigned,
              COALESCE(push_new_feature_request,TRUE) AS push_new_feature_request,
              COALESCE(push_inbox_off,FALSE) AS push_inbox_off,
              COALESCE(email_assigned,FALSE) AS email_assigned,
              COALESCE(email_new_ticket,TRUE) AS email_new_ticket
         FROM admin_users WHERE id=$1`, [req.admin.id]);
    res.json({ ok: true, enabled: PUSH_READY, devices: r.rows, prefs: a.rows[0] || {} });
  } catch (e) {
    res.json({ ok: false, reason: e.message });
  }
});

// Email and push are independent switches — you might want a phone buzz for a
// new ticket but not an email, or both, or neither while you are away.
app.post('/api/push/prefs', requireAdmin, async (req, res) => {
  try {
    const allowed = ['push_new_ticket', 'push_user_reply', 'push_uptime', 'push_kora', 'push_assigned', 'email_new_ticket', 'push_chat', 'push_reminders',
                     'push_new_feature_request', 'push_inbox_off', 'email_assigned', 'push_kicket'];
    const sets = [], vals = [];
    for (const k of allowed) {
      if (typeof req.body[k] === 'boolean') { sets.push(`${k}=$${sets.length + 1}`); vals.push(req.body[k]); }
    }
    if (!sets.length) return res.json({ ok: true });
    vals.push(req.admin.id);
    await pool.query(`UPDATE admin_users SET ${sets.join(',')} WHERE id=$${vals.length}`, vals);
    res.json({ ok: true });
  } catch (e) {
    res.json({ ok: false, reason: e.message });
  }
});

// Prove it works on this device before trusting it with a real ticket.
app.post('/api/push/test', requireAdmin, async (req, res) => {
  if (!PUSH_READY) return res.json({ ok: false, reason: 'Push is not configured on the server.' });
  const n = (await pool.query(`SELECT COUNT(*)::int c FROM push_subscriptions WHERE admin_id=$1`, [req.admin.id])).rows[0].c;
  if (!n) return res.json({ ok: false, reason: 'No devices enrolled yet — turn on notifications first.' });
  // Only the person who pressed it, on their own devices. It used to go to every
  // admin through pushToAdmins, whose studio filter left out staff limited to
  // certain studios, so their test never arrived (Jo 2026-12-29).
  await pushToAdmin(req.admin.id, 'Kronara support', 'Test notification — push is working on this device.', '/', null);
  res.json({ ok: true, devices: n });
});

app.post('/api/tickets/:id/forward', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const note = String(req.body.note || '').trim();

    const q = await pool.query(
      `SELECT t.*, a.api_key AS app_api_key, a.callback_url AS app_callback_url
         FROM tickets t LEFT JOIN apps a ON a.id = t.app_id
        WHERE t.id = $1`, [id]
    );
    if (!q.rows.length) return res.json({ ok: false, reason: 'Not found' });
    const t = q.rows[0];

    if (t.forwarded_at) {
      return res.json({ ok: true, alreadyForwarded: true, forwardedAt: t.forwarded_at });
    }

    const base = t.callback_url || t.app_callback_url;
    if (!base || !t.external_id || !t.app_api_key) {
      // Without a callback there is nowhere to forward TO. Say so rather than
      // marking it forwarded and letting it disappear into a gap.
      return res.json({
        ok: false,
        reason: 'That spawn has no callback URL registered, so it cannot receive a forward. Reply here instead.'
      });
    }

    // Read the status and the content type before parsing.
    //
    // Blindly calling .json() means any non-JSON response surfaces as
    // "Unexpected token '<'", which tells the reader nothing and hides the
    // actual cause — a spawn mid-restart serving its host's HTML error page
    // looks identical to a genuine refusal. The status is the useful part.
    let r, httpStatus = 0, raw = '';
    try {
      const resp = await fetch(base.replace(/\/$/, '') + '/api/hooks/ticketForward', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': t.app_api_key },
        body: JSON.stringify({
          externalId: t.external_id,
          note,
          forwardedBy: req.admin.name || req.admin.email || 'Support',
        }),
      });
      httpStatus = resp.status;
      raw = await resp.text();
      if ((resp.headers.get('content-type') || '').includes('application/json')) {
        try { r = JSON.parse(raw); } catch (_) { r = null; }
      }
    } catch (err) {
      return res.json({ ok: false, reason: 'Could not reach that studio (' + err.message + '). It may be restarting — try again in a moment.' });
    }

    if (!r) {
      // HTML from a JSON endpoint has two quite different causes, and guessing
      // wrong sends you looking in the wrong place. A 404 means that spawn does
      // not have this route — it is on an older build, since passing a ticket
      // down only exists from a certain release. A 5xx or a gateway page means
      // it is genuinely restarting. Only the second is worth retrying.
      const looksLikeAnErrorPage = /^\s*<(!doctype|html)/i.test(raw);
      let reason;
      if (httpStatus === 404) {
        reason = 'That studio is on an older build that cannot receive a passed-down ticket yet. '
               + 'It needs updating first — reply here in the meantime.';
      } else if (looksLikeAnErrorPage) {
        reason = 'That studio returned a web page instead of an answer (HTTP ' + httpStatus + '). '
               + 'It is probably restarting — try again in a minute.';
      } else {
        reason = 'That studio gave an unreadable reply (HTTP ' + httpStatus + ').';
      }
      return res.json({ ok: false, reason });
    }
    if (!r.ok) {
      return res.json({ ok: false, reason: 'That studio refused the forward: ' + (r.reason || 'no reason given') });
    }

    await pool.query(
      `UPDATE tickets SET forwarded_at = NOW(), forwarded_by = $2, updated_at = NOW() WHERE id = $1`,
      [id, req.admin.name || req.admin.email || 'Support']
    );
    // Recorded as a note so the trail reads in order alongside the replies,
    // rather than being a flag you have to go looking for.
    await pool.query(
      `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
       VALUES ($1,'note',$2,$3,$4,'dashboard')`,
      [id, req.admin.name || 'Support', req.admin.email || '',
       'Forwarded to the studio admin' + (note ? ': ' + note : '.')]
    );

    res.json({ ok: true });
  } catch (e) {
    console.error('[ticket forward]', e.message);
    res.json({ ok: false, reason: e.message });
  }
});

app.post('/api/tickets/:id/note', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { body } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });

    await pool.query(
      'INSERT INTO ticket_notes (ticket_id, admin_id, body) VALUES ($1,$2,$3)',
      [id, req.admin.id, body]
    );
    res.json({ ok: true });
  } catch(e) {
    console.error('[note]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Update ticket (status, priority)
app.patch('/api/tickets/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status, priority } = req.body;

    const sets = [];
    const params = [];
    let idx = 1;

    const before = status ? (await pool.query(`SELECT status FROM tickets WHERE id=$1`, [id])).rows[0] : null;
    if (status) { sets.push(`status=$${idx++}`); params.push(status); }
    if (priority) { sets.push(`priority=$${idx++}`); params.push(priority); }
    sets.push(`updated_at=NOW()`);

    params.push(id);
    await pool.query(`UPDATE tickets SET ${sets.join(',')} WHERE id=$${idx}`, params);

    // Resolved or closed: they get one email with the whole conversation.
    const done = (v) => v === 'resolved' || v === 'closed';
    let emailed = false;
    if (before && done(status) && !done(before.status)) emailed = await sendTicketCopy(id).catch(e => { console.error('[ticket copy]', e.message); return false; });
    res.json({ ok: true, emailed });
  } catch(e) {
    console.error('[update]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// "Here's a copy of your conversation" when a ticket is resolved or closed
// (Jud, 2026-12-31). Only tickets that are ours (a studio's own customer is
// the studio's to write to), only when support answered, to a real address.
async function sendTicketCopy(id) {
  const t = (await pool.query(`SELECT id, from_email, from_name, destination, forwarded_at, copy_sent_at FROM tickets WHERE id=$1`, [id])).rows[0];
  if (!t || (t.destination && t.destination !== 'kronara') || t.forwarded_at) return false;
  const msgs = (await pool.query(
    `SELECT sender_type, sender_name, body, created_at FROM ticket_messages WHERE ticket_id=$1 ORDER BY created_at`, [id])).rows
    .filter(m => m.sender_type === 'user' || m.sender_type === 'admin')
    .map(m => ({ mine: m.sender_type === 'user', agent: m.sender_type === 'admin', who: m.sender_name, body: m.body, at: m.created_at }));
  if (!closeEmail.shouldSend(t.from_email, msgs, t.copy_sent_at)) return false;
  await pool.query(`UPDATE tickets SET copy_sent_at=NOW() WHERE id=$1`, [id]);
  await sendMail({ to: t.from_email, subject: 'Your conversation with Kronara support',
    html: closeEmail.transcriptHtml({ brand: 'Kronara support', name: t.from_name, msgs,
      footer: 'Need anything else? Ask Kora in your app and tap "Talk to a human".' }) });
  return true;
}

// Delete ticket
app.delete('/api/tickets/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM tickets WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[delete]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Dashboard Stats ─────────────────────────────────────────────────
app.get('/api/stats', requireAdmin, async (req, res) => {
  try {
    const scope = bridgeScope(req);
    const tWhere = scope ? `WHERE ${HOST_SQL('callback_url')} = ANY($1)` : '';
    const sp = scope ? [scope] : [];
    const stats = await pool.query(`
      SELECT
        COUNT(*) FILTER (WHERE status='open') as open_count,
        COUNT(*) FILTER (WHERE status='in_progress') as in_progress_count,
        COUNT(*) FILTER (WHERE status='resolved') as resolved_count,
        COUNT(*) FILTER (WHERE status='closed') as closed_count,
        COUNT(*) as total_count,
        COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours') as today_count,
        -- Live and with a studio, by either route in. Not a to-do list: it is
        -- here so the volume being handled elsewhere is visible rather than
        -- invisible, which is the whole reason these still come through.
        COUNT(*) FILTER (
          WHERE status IN ('open','in_progress')
            AND (forwarded_at IS NOT NULL OR destination='studio')
        ) as with_studio_count,
        -- The subset that has gone quiet. This one IS a to-do list.
        COUNT(*) FILTER (
          WHERE status IN ('open','in_progress') AND stale_at IS NOT NULL
        ) as stale_count
      FROM tickets ${tWhere}
    `, sp);

    const byApp = await pool.query(`
      SELECT a.name, a.slug, a.color, COUNT(t.id) as count,
             COUNT(t.id) FILTER (WHERE t.status='open') as open_count
      FROM apps a LEFT JOIN tickets t ON t.app_id=a.id ${scope ? `AND ${HOST_SQL('t.callback_url')} = ANY($1)` : ''}
      ${scope ? `WHERE ${HOST_SQL('a.callback_url')} = ANY($1) OR EXISTS (SELECT 1 FROM tickets t2 WHERE t2.app_id=a.id AND ${HOST_SQL('t2.callback_url')} = ANY($1))` : ''}
      GROUP BY a.id ORDER BY a.name
    `, sp);

    const newRequests = await pool.query(
      `SELECT COUNT(*) AS c FROM feature_requests WHERE status='new' ${scope ? `AND ${HOST_SQL('callback_url')} = ANY($1)` : ''}`, sp);
    stats.rows[0].new_requests_count = newRequests.rows[0].c;

    res.json({ ok: true, stats: stats.rows[0], byApp: byApp.rows });
  } catch(e) {
    console.error('[stats]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Feature Requests (intake) + Dev Tracker (working backlog) ────────
app.get('/api/requests', requireAdmin, async (req, res) => {
  try {
    const status = req.query.status || 'new';
    const params = [];
    let where = '1=1';
    if (status !== 'all') { params.push(status); where = `fr.status = $${params.length}`; }
    const scope = bridgeScope(req);
    if (scope) { params.push(scope); where += ` AND ${HOST_SQL('fr.callback_url')} = ANY($${params.length})`; }
    const result = await pool.query(
      `SELECT fr.*, a.name AS app_name, a.color AS app_color
       FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id
       WHERE ${where} ORDER BY fr.created_at DESC LIMIT 200`,
      params
    );
    res.json({ ok: true, requests: result.rows });
  } catch(e) {
    console.error('[requests]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Get a single request with its message thread and internal notes
app.get('/api/requests/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const request = await pool.query(
      `SELECT fr.*, a.name AS app_name, a.color AS app_color
       FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id WHERE fr.id=$1`,
      [id]
    );
    if (request.rows.length === 0) return res.json({ ok: false, reason: 'Not found' });

    const messages = await pool.query(
      `SELECT * FROM feature_request_messages WHERE feature_request_id=$1 ORDER BY created_at ASC`,
      [id]
    );
    const notes = await pool.query(
      `SELECT n.*, u.name as admin_name FROM feature_request_notes n
       LEFT JOIN admin_users u ON u.id=n.admin_id
       WHERE n.feature_request_id=$1 ORDER BY n.created_at ASC`,
      [id]
    );

    res.json({ ok: true, request: request.rows[0], messages: messages.rows, notes: notes.rows });
  } catch(e) {
    console.error('[requests/:id]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Admin replies to a feature request. Unlike the ticket reply callback, this
// one is AWAITED and its response checked -- same reasoning as notifySpawn
// below: a fire-and-forget callback here would let a reply look sent when
// the spawn never got it, and a requester's question would go unanswered
// with nothing to say so. Falls back to emailing the requester directly
// whenever the callback is missing, unreachable, or fails.
app.post('/api/requests/:id/reply', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { body, imageUrl, imageUrls } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });
    const shots = normalizeImageUrls(imageUrls && imageUrls.length ? imageUrls : imageUrl);
    const shot = shots[0] || null; // legacy single-column compat

    const fr = (await pool.query(
      `SELECT fr.*, a.name AS app_name, a.color AS app_color, a.api_key AS app_api_key, a.callback_url AS app_callback_url
       FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id WHERE fr.id=$1`,
      [id]
    )).rows[0];
    if (!fr) return res.json({ ok: false, reason: 'Not found' });

    await pool.query(
      `INSERT INTO feature_request_messages (feature_request_id, sender_type, sender_name, sender_email, body, source, image_url, image_urls)
       VALUES ($1,'admin',$2,$3,$4,'dashboard',$5,$6)`,
      [id, req.admin.name || req.admin.email, req.admin.email, body, shot, shots.length ? shots : null]
    );
    await pool.query(`UPDATE feature_requests SET updated_at=NOW() WHERE id=$1`, [id]);

    const callbackBase = fr.callback_url || fr.app_callback_url;
    let delivered = false, deliverError = null;

    if (callbackBase && fr.external_id && fr.app_api_key) {
      try {
        const resp = await fetch(callbackBase.replace(/\/$/, '') + '/api/hooks/featureRequestReply', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-API-Key': fr.app_api_key },
          body: JSON.stringify({
            externalId: fr.external_id,
            body,
            imageUrl: shot,
            imageUrls: shots,
            senderName: req.admin.name || 'Support',
            senderEmail: req.admin.email || ''
          }),
          signal: AbortSignal.timeout(10000),
        });
        const text = await resp.text().catch(() => '');
        let parsed; try { parsed = JSON.parse(text); } catch(_) { parsed = null; }
        if (resp.ok && parsed && parsed.ok === true) {
          delivered = true;
        } else {
          deliverError = !resp.ok ? `Spawn returned HTTP ${resp.status}` : 'Spawn accepted the call but reported failure.';
          console.error(`[requests/reply→app callback] ${callbackBase} ${deliverError}: ${text.slice(0,300)}`);
        }
      } catch(err) {
        deliverError = err.message || 'Network error reaching the spawn.';
        console.error('[requests/reply→app callback]', callbackBase, err.message);
      }
    } else {
      deliverError = 'Missing callback_url, external_id, or app_api_key on this request.';
    }

    // Never let a reply go silently unheard -- if it didn't land in-app,
    // it goes to the requester's inbox directly instead.
    if (!delivered) {
      sendMail({
        to: fr.from_email,
        subject: `Re: ${fr.title || 'Your feature request'} — ${fr.app_name || 'Support'}`,
        html: `
          <div style="font-family:sans-serif;max-width:600px;margin:0 auto;">
            <div style="background:${fr.app_color || '#6366f1'};color:#fff;padding:16px 20px;border-radius:8px 8px 0 0;">
              <strong>${fr.app_name || 'Support'}</strong> — Reply to your feature request
            </div>
            <div style="border:1px solid #e5e7eb;border-top:0;padding:20px;border-radius:0 0 8px 8px;">
              <p>Hi ${fr.from_name || 'there'},</p>
              <div style="white-space:pre-wrap;margin:16px 0;padding:16px;background:#f9fafb;border-radius:6px;">${body}</div>
              ${shots.map(s => `<img src="${s}" alt="screenshot" style="max-width:100%;border-radius:6px;border:1px solid #e5e7eb;margin-bottom:16px;">`).join('')}
              <hr style="border:0;border-top:1px solid #e5e7eb;margin:16px 0;">
              <p style="color:#6b7280;font-size:14px;">Simply reply to this email to respond.</p>
            </div>
          </div>
        `,
        replyTo: process.env.ADMIN_EMAIL
      });
    }

    res.json({ ok: true, delivered: delivered ? 'app' : 'email', deliverError: delivered ? null : deliverError });
  } catch(e) {
    console.error('[requests/reply]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Internal note on a feature request -- never sent to the requester.
app.post('/api/requests/:id/note', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { body } = req.body;
    if (!body) return res.json({ ok: false, reason: 'body required' });
    await pool.query(
      `INSERT INTO feature_request_notes (feature_request_id, admin_id, body) VALUES ($1,$2,$3)`,
      [id, req.admin.id, body]
    );
    res.json({ ok: true });
  } catch(e) {
    console.error('[requests/notes]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Move an intake request onto the working backlog. This is the one action
// that both creates the dev_tracker card AND tells the submitting spawn —
// everything else about a card (editing priority later, marking it done)
// happens on the dev_tracker endpoints below and never touches the spawn.
app.post('/api/requests/:id/move', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { category, priority, assignedTo, timelineNote } = req.body || {};

    const fr = (await pool.query(
      `SELECT fr.*, a.api_key AS app_api_key FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id WHERE fr.id=$1`,
      [id]
    )).rows[0];
    if (!fr) return res.json({ ok: false, reason: 'Not found' });
    if (fr.status === 'moved') return res.json({ ok: false, reason: 'Already moved.' });
    if (fr.status === 'done') return res.json({ ok: false, reason: 'Already completed.' });

    const cardId = uuidv4();
    await pool.query(
      `INSERT INTO dev_tracker (id, source_request_id, title, description, priority, category, assigned_to, timeline_note)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [cardId, fr.id, fr.title, fr.description || '', priority || 'normal', category || '', assignedTo || '', timelineNote || '']
    );

    const movedAt = new Date().toISOString();
    await pool.query(
      `UPDATE feature_requests SET status='moved', moved_to=$1, moved_at=$2, moved_by=$3, timeline_note=$5, updated_at=NOW() WHERE id=$4`,
      [cardId, movedAt, req.admin.name || req.admin.email, fr.id, timelineNote || '']
    );

    // Tell the spawn, and actually find out whether it heard -- AWAITED, with
    // a timeout, checking the response status. This used to fire-and-forget:
    // the admin action reported "the studio has been told" the instant a
    // callback_url/key/external_id existed to try with, regardless of whether
    // the request went anywhere or came back an error. A staff member's
    // request sat "moved" here and "submitted" on their own app with nothing
    // anywhere to say the notification never landed.
    const { notified, notifyError } = await notifySpawn(fr, 'moved', movedAt, timelineNote);
    await pool.query(`UPDATE feature_requests SET notified=$1, notify_error=$2 WHERE id=$3`, [notified, notifyError, fr.id]);

    res.json({ ok: true, cardId, notified, notifyError: notified ? null : notifyError });
  } catch(e) {
    console.error('[requests/move]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Complete (Jud, 2026-12-14): the work is already finished, so close the
// request in one step. A finished card goes on the dev tracker by itself (or
// the card it already has is marked done), and the requester hears "done" once,
// never "moved" first.
app.post('/api/requests/:id/complete', requireAdmin, async (req, res) => {
  try {
    const category = String((req.body || {}).category || '').slice(0, 80);
    const actorName = req.admin.name || req.admin.email || '';
    const doneAt = new Date().toISOString();
    let fr, reason = null;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Locked, so a double tap can't make two cards or tell them twice.
      fr = (await client.query(
        `SELECT fr.*, a.api_key AS app_api_key FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id WHERE fr.id=$1 FOR UPDATE OF fr`,
        [req.params.id]
      )).rows[0];
      if (!fr) reason = 'Not found';
      else if (fr.status === 'done') reason = 'Already completed.';
      else {
        const had = await client.query(
          `UPDATE dev_tracker SET status='done', completed_at=COALESCE(completed_at,$2), completed_by=COALESCE(NULLIF(completed_by,''),$3) WHERE source_request_id=$1 RETURNING id`,
          [fr.id, doneAt, actorName]);
        let cardId = had.rows[0] && had.rows[0].id;
        if (!cardId) {
          cardId = uuidv4();
          await client.query(
            `INSERT INTO dev_tracker (id, source_request_id, title, description, category, status, completed_at, completed_by)
             VALUES ($1,$2,$3,$4,$5,'done',$6,$7)`,
            [cardId, fr.id, fr.title, fr.description || '', category, doneAt, actorName]);
        }
        await client.query(
          `UPDATE feature_requests SET status='done', moved_to=$1, moved_at=$2, moved_by=$3, notified=FALSE, notify_error=NULL, updated_at=NOW() WHERE id=$4`,
          [cardId, doneAt, actorName, fr.id]);
      }
      await client.query(reason ? 'ROLLBACK' : 'COMMIT');
    } catch (e) { await client.query('ROLLBACK').catch(() => {}); throw e; }
    finally { client.release(); }
    if (reason) return res.json({ ok: false, reason });

    const { notified, notifyError } = await notifySpawn(fr, 'done', doneAt, fr.timeline_note);
    await pool.query(`UPDATE feature_requests SET notified=$1, notify_error=$2 WHERE id=$3`, [notified, notifyError, fr.id]);
    res.json({ ok: true, notified, notifyError: notified ? null : notifyError });
  } catch(e) {
    console.error('[requests/complete]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Try again after a failed (or never-attempted) notification. Does not touch
// dev_tracker or re-run the move -- the card already exists; this only
// retries telling the spawn.
app.post('/api/requests/:id/retry-notify', requireAdmin, async (req, res) => {
  try {
    const fr = (await pool.query(
      `SELECT fr.*, a.api_key AS app_api_key FROM feature_requests fr LEFT JOIN apps a ON a.id = fr.app_id WHERE fr.id=$1`,
      [req.params.id]
    )).rows[0];
    if (!fr) return res.json({ ok: false, reason: 'Not found' });
    if (fr.status !== 'moved' && fr.status !== 'done') return res.json({ ok: false, reason: 'This request has not been moved or completed yet.' });

    const { notified, notifyError } = await notifySpawn(fr, fr.status, fr.moved_at ? fr.moved_at.toISOString() : new Date().toISOString(), fr.timeline_note);
    await pool.query(`UPDATE feature_requests SET notified=$1, notify_error=$2 WHERE id=$3`, [notified, notifyError, fr.id]);
    res.json({ ok: true, notified, notifyError: notified ? null : notifyError });
  } catch(e) {
    console.error('[requests/retry-notify]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Shared by /move, /complete, /retry-notify, and the dev-tracker "Mark done" transition.
// Returns what actually happened, not what we hoped would happen -- callers
// persist this rather than inferring success from "we had enough to try with".
async function notifySpawn(fr, status, movedAt, timelineNote) {
  if (!fr.callback_url || !fr.external_id || !fr.app_api_key) {
    return { notified: false, notifyError: 'Missing callback_url, external_id, or app_api_key on this request.' };
  }
  try {
    const resp = await fetch(fr.callback_url.replace(/\/$/, '') + '/api/hooks/featureRequestUpdate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': fr.app_api_key },
      body: JSON.stringify({ externalId: fr.external_id, status, movedAt, timelineNote: timelineNote || '' }),
      signal: AbortSignal.timeout(10000),
    });
    const text = await resp.text().catch(() => '');
    if (!resp.ok) {
      console.error(`[requests/notifySpawn] ${fr.callback_url} responded ${resp.status}: ${text.slice(0,300)}`);
      return { notified: false, notifyError: `Spawn returned HTTP ${resp.status}` };
    }
    let body; try { body = JSON.parse(text); } catch(_) { body = null; }
    if (!body || body.ok !== true) {
      console.error(`[requests/notifySpawn] ${fr.callback_url} returned non-ok body: ${text.slice(0,300)}`);
      return { notified: false, notifyError: 'Spawn accepted the call but reported failure.' };
    }
    return { notified: true, notifyError: null };
  } catch(err) {
    console.error('[requests/notifySpawn]', fr.callback_url, err.message);
    return { notified: false, notifyError: err.message || 'Network error reaching the spawn.' };
  }
}

app.get('/api/dev-tracker', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT dt.*, fr.spawn, fr.spawn_name, fr.from_email, fr.from_name
       FROM dev_tracker dt LEFT JOIN feature_requests fr ON fr.id = dt.source_request_id
       ORDER BY CASE WHEN dt.status='backlog' THEN 0 ELSE 1 END,
                CASE dt.priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 WHEN 'low' THEN 2 ELSE 1 END,
                dt.created_at DESC`
    );
    res.json({ ok: true, items: result.rows });
  } catch(e) {
    console.error('[dev-tracker]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/dev-tracker', requireAdmin, async (req, res) => {
  try {
    const item = req.body || {};
    const actorName = req.admin.name || req.admin.email || '';
    if (item.id) {
      const sets = [], vals = [];
      let idx = 1;
      const set = (col, val) => { sets.push(`${col}=$${idx++}`); vals.push(val); };
      if (item.title !== undefined) set('title', item.title);
      if (item.description !== undefined) set('description', item.description);
      if (item.status !== undefined) set('status', item.status);
      if (item.priority !== undefined) set('priority', item.priority);
      if (item.category !== undefined) set('category', item.category);
      if (item.assignedTo !== undefined) set('assigned_to', item.assignedTo);
      if (item.timelineNote !== undefined) set('timeline_note', item.timelineNote);
      if (item.sectionId !== undefined) set('section_id', item.sectionId || null);
      if (item.status === 'done') { set('completed_at', new Date().toISOString()); set('completed_by', actorName); }
      if (item.status === 'backlog') { set('completed_at', null); set('completed_by', ''); }
      if (sets.length) {
        vals.push(item.id);
        await pool.query(`UPDATE dev_tracker SET ${sets.join(',')} WHERE id=$${idx}`, vals);
      }

      // Marking a card done here is the only other action (besides /move)
      // that should tell the spawn -- a card can be linked to the request
      // that spawned it, and the staff member who filed it is waiting to
      // hear it shipped. Guarded on the linked request not already being
      // 'done' so re-toggling backlog<->done on an already-notified card
      // doesn't spam a second notification.
      let notified, notifyError;
      if (item.status === 'done') {
        const linked = (await pool.query(
          `SELECT fr.*, a.api_key AS app_api_key FROM dev_tracker dt
           JOIN feature_requests fr ON fr.id = dt.source_request_id
           LEFT JOIN apps a ON a.id = fr.app_id
           WHERE dt.id=$1`,
          [item.id]
        )).rows[0];
        if (linked && linked.status !== 'done') {
          const doneAt = new Date().toISOString();
          const timelineNote = item.timelineNote !== undefined ? item.timelineNote : linked.timeline_note;
          ({ notified, notifyError } = await notifySpawn(linked, 'done', doneAt, timelineNote));
          await pool.query(`UPDATE feature_requests SET status='done', notified=$1, notify_error=$2, updated_at=NOW() WHERE id=$3`, [notified, notifyError, linked.id]);
        }
      }

      res.json({ ok: true, ...(notified !== undefined ? { notified, notifyError: notified ? null : notifyError } : {}) });
    } else {
      if (!item.title) return res.json({ ok: false, reason: 'title required' });
      await pool.query(
        `INSERT INTO dev_tracker (title, description, priority, category, assigned_to, timeline_note, section_id) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [item.title, item.description || '', item.priority || 'normal', item.category || '', item.assignedTo || '', item.timelineNote || '', item.sectionId || null]
      );
      res.json({ ok: true });
    }
  } catch(e) {
    console.error('[dev-tracker save]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.delete('/api/dev-tracker/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query(`DELETE FROM dev_tracker WHERE id=$1`, [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[dev-tracker delete]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// appId query param, defaulting to the 'aradia-time' app -- never a hardcoded
// id, so a second product's tree can be added later just by seeding a second
// app_id and passing ?appId= for it.
async function resolveTreeAppId(req) {
  if (req.query.appId) return parseInt(req.query.appId, 10);
  const r = await pool.query(`SELECT id FROM apps WHERE slug='aradia-time'`);
  return r.rows[0]?.id || null;
}

// Flat list of every tree node for the app -- feeds the section picker
// dropdown (indented by depth on the client) and the tree page's own fetch.
app.get('/api/tree-sections', requireAdmin, async (req, res) => {
  try {
    const appId = await resolveTreeAppId(req);
    if (!appId) return res.json({ ok: true, sections: [] });
    const r = await pool.query(
      `SELECT id, parent_id, slug, label, sort_order FROM tree_sections WHERE app_id=$1 ORDER BY sort_order`,
      [appId]
    );
    res.json({ ok: true, sections: r.rows });
  } catch(e) {
    console.error('[tree-sections]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Create or rename a tree section -- same id-presence convention as
// POST /api/dev-tracker. slug only exists to satisfy the table's (app_id,
// slug) unique constraint from the original code-seeded taxonomy; a
// section added here gets a generated one since nothing keys off it.
app.post('/api/tree-sections', requireAdmin, async (req, res) => {
  try {
    const body = req.body || {};
    if (body.id) {
      if (!body.label) return res.json({ ok: false, reason: 'label required' });
      await pool.query(`UPDATE tree_sections SET label=$1 WHERE id=$2`, [body.label, body.id]);
      return res.json({ ok: true });
    }
    if (!body.label) return res.json({ ok: false, reason: 'label required' });
    const appId = await resolveTreeAppId(req);
    if (!appId) return res.json({ ok: false, reason: 'No app to attach this section to' });
    const parentId = body.parentId || null;
    const maxOrder = await pool.query(
      `SELECT COALESCE(MAX(sort_order), -1) AS m FROM tree_sections WHERE app_id=$1 AND parent_id ${parentId ? '= $2' : 'IS NULL'}`,
      parentId ? [appId, parentId] : [appId]
    );
    const slug = 'custom.' + uuidv4();
    const r = await pool.query(
      `INSERT INTO tree_sections (app_id, parent_id, slug, label, sort_order) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [appId, parentId, slug, body.label, parseInt(maxOrder.rows[0].m, 10) + 1]
    );
    res.json({ ok: true, id: r.rows[0].id });
  } catch(e) {
    console.error('[tree-sections save]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Cascades to child sections (tree_sections.parent_id ON DELETE CASCADE) and
// orphans any cards tagged here or on a deleted child (dev_tracker.section_id
// ON DELETE SET NULL puts them back in the untagged backlog, never deletes them).
app.delete('/api/tree-sections/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query(`DELETE FROM tree_sections WHERE id=$1`, [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[tree-sections delete]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Dev Tracker Progress Tree — full nested tree with a rolled-up % complete
// per node and the items directly tagged to each one. Computed in JS on
// every read: the dataset here is dozens to low hundreds of rows, not worth
// a recursive CTE (nothing else in this file uses one).
//
// A node with zero items anywhere beneath it (including itself) rolls up to
// percent:null, rendered as "not tracked yet" client-side -- never 0% or
// 100%, since several leaves (the Admin > Scheduling cross-references) are
// deliberately never tagged directly.
app.get('/api/dev-tracker-tree', requireAdmin, async (req, res) => {
  try {
    const appId = await resolveTreeAppId(req);
    if (!appId) return res.json({ ok: true, tree: [] });
    const sections = (await pool.query(
      `SELECT id, parent_id, slug, label, sort_order FROM tree_sections WHERE app_id=$1 ORDER BY sort_order`,
      [appId]
    )).rows;
    const items = (await pool.query(
      `SELECT dt.id, dt.title, dt.status, dt.priority, dt.description, dt.section_id
         FROM dev_tracker dt JOIN tree_sections ts ON ts.id = dt.section_id
        WHERE ts.app_id=$1
        ORDER BY CASE WHEN dt.status='backlog' THEN 0 ELSE 1 END, dt.created_at DESC`,
      [appId]
    )).rows;

    const byId = new Map(sections.map(s => [s.id, s]));
    const children = new Map();
    sections.forEach(s => {
      if (!s.parent_id) return;
      if (!children.has(s.parent_id)) children.set(s.parent_id, []);
      children.get(s.parent_id).push(s.id);
    });
    const directItems = new Map();
    items.forEach(it => {
      if (!directItems.has(it.section_id)) directItems.set(it.section_id, []);
      directItems.get(it.section_id).push(it);
    });

    const rollupCache = new Map();
    function rollup(id) {
      if (rollupCache.has(id)) return rollupCache.get(id);
      const own = directItems.get(id) || [];
      let done = own.filter(i => i.status === 'done').length;
      let total = own.length;
      for (const childId of (children.get(id) || [])) {
        const c = rollup(childId);
        done += c.done; total += c.total;
      }
      const result = { done, total };
      rollupCache.set(id, result);
      return result;
    }

    function buildNode(id) {
      const s = byId.get(id);
      const { done, total } = rollup(id);
      return {
        id: s.id,
        label: s.label,
        done, total,
        percent: total === 0 ? null : Math.round((done / total) * 100),
        items: directItems.get(id) || [],
        children: (children.get(id) || []).map(buildNode),
      };
    }

    const roots = sections.filter(s => !s.parent_id).map(s => buildNode(s.id));
    res.json({ ok: true, tree: roots });
  } catch(e) {
    console.error('[dev-tracker-tree]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Changelog authoring ("What's New") ────────────────────────────────
// Everything here is scoped to one app at a time (?appId=), since a changelog
// is specific to the codebase it describes -- "Aradia Time" and any other
// registered app never share entries.
app.get('/api/changelog', requireAdmin, async (req, res) => {
  try {
    const appId = parseInt(req.query.appId, 10);
    if (!appId) return res.json({ ok: false, reason: 'appId required' });
    const r = await pool.query(`SELECT * FROM changelog_entries WHERE app_id=$1 ORDER BY created_at DESC`, [appId]);
    res.json({
      ok: true,
      entries: r.rows.map(e => ({
        id: e.id, versionLabel: e.version_label || '', title: e.title,
        body: Array.isArray(e.body) ? e.body : [], category: e.category || '',
        audience: e.audience || 'all', published: !!e.published,
        announcedAt: e.announced_at, createdAt: e.created_at,
      })),
    });
  } catch(e) {
    console.error('[changelog list]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/changelog', requireAdmin, async (req, res) => {
  try {
    const { id, appId, versionLabel, title, body, category, audience } = req.body || {};
    if (!title) return res.json({ ok: false, reason: 'title required' });
    const bodyArr = Array.isArray(body) ? body.map(s => String(s || '').trim()).filter(Boolean)
      : String(body || '').split('\n').map(s => s.trim()).filter(Boolean);
    const aud = audience === 'admin' ? 'admin' : 'all';
    if (id) {
      await pool.query(
        `UPDATE changelog_entries SET version_label=$1, title=$2, body=$3, category=$4, audience=$5, updated_at=NOW() WHERE id=$6`,
        [versionLabel || '', title, JSON.stringify(bodyArr), category || '', aud, id]
      );
      return res.json({ ok: true, entryId: id });
    }
    if (!appId) return res.json({ ok: false, reason: 'appId required for a new entry' });
    const newId = uuidv4();
    await pool.query(
      `INSERT INTO changelog_entries (id, app_id, version_label, title, body, category, audience, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [newId, appId, versionLabel || '', title, JSON.stringify(bodyArr), category || '', aud, req.admin.name || req.admin.email]
    );
    res.json({ ok: true, entryId: newId });
  } catch(e) {
    console.error('[changelog save]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/changelog/:id/publish', requireAdmin, async (req, res) => {
  try {
    await pool.query(`UPDATE changelog_entries SET published=TRUE, updated_at=NOW() WHERE id=$1`, [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[changelog publish]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Publishes (if not already) and broadcasts to every spawn registered for
// this entry's app -- one entry, many studios, unlike a feature request's
// single callback. Each spawn does its OWN local push fan-out on receipt
// (it has the push subscriptions and preference columns; this dashboard
// doesn't), so failure to reach one spawn never blocks the others.
app.post('/api/changelog/:id/announce', requireAdmin, async (req, res) => {
  try {
    const entry = (await pool.query(
      `SELECT ce.*, a.api_key AS app_api_key FROM changelog_entries ce LEFT JOIN apps a ON a.id = ce.app_id WHERE ce.id=$1`,
      [req.params.id]
    )).rows[0];
    if (!entry) return res.json({ ok: false, reason: 'Not found' });
    await pool.query(`UPDATE changelog_entries SET published=TRUE, announced_at=NOW(), updated_at=NOW() WHERE id=$1`, [entry.id]);

    const spawns = (await pool.query(
      `SELECT slug, name, base_url FROM tenants WHERE app_id=$1 AND base_url IS NOT NULL AND base_url <> '' AND listed IS NOT FALSE`,
      [entry.app_id]
    )).rows;

    let sent = 0, failed = 0;
    const results = await Promise.allSettled(spawns.map(t =>
      fetch(t.base_url.replace(/\/$/, '') + '/api/hooks/changelogAnnounce', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': entry.app_api_key },
        body: JSON.stringify({
          entryId: entry.id, title: entry.title,
          body: Array.isArray(entry.body) ? entry.body : [],
          audience: entry.audience, category: entry.category || '',
        }),
        signal: AbortSignal.timeout(10000),
      }).then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); })
    ));
    results.forEach((r, i) => {
      if (r.status === 'fulfilled') sent++;
      else { failed++; console.error('[changelog announce]', spawns[i].slug, r.reason && r.reason.message); }
    });

    res.json({ ok: true, spawnsSent: sent, spawnsFailed: failed, spawnsTotal: spawns.length });
  } catch(e) {
    console.error('[changelog announce]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.delete('/api/changelog/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query(`DELETE FROM changelog_reads WHERE entry_id=$1`, [req.params.id]);
    await pool.query(`DELETE FROM changelog_entries WHERE id=$1`, [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[changelog delete]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Apps Management ─────────────────────────────────────────────────
app.get('/api/apps', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM apps ORDER BY name');
    res.json({ ok: true, apps: result.rows });
  } catch(e) {
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/apps', requireAdmin, async (req, res) => {
  try {
    const { name, slug, color } = req.body;
    if (!name || !slug) return res.json({ ok: false, reason: 'name and slug required' });
    const apiKey = 'sk_' + uuidv4().replace(/-/g, '');
    await pool.query(
      'INSERT INTO apps (name, slug, api_key, color) VALUES ($1,$2,$3,$4)',
      [name, slug, apiKey, color || '#6366f1']
    );
    res.json({ ok: true, apiKey });
  } catch(e) {
    console.error('[apps]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Kora Health ──────────────────────────────────────────────────────
// Pulls each spawn's bad-answer/KB-drift signal on demand (there is no
// polling infra in this dashboard, and a live check is cheap enough not to
// need one). Each spawn exposes this at /api/hooks/koraHealth, guarded by
// the same shared X-API-Key every other hook here uses. One slow or
// unreachable spawn must not blank out the rest, so this fetches all of them
// in parallel and reports per-app success/failure rather than failing the
// whole request.
// opts.drift: also ask for the help-docs drift scan. Heavy on the studio, so
// only the 2 a.m. daily check asks (Jud, 2026-12-29); the page never does.
async function koraHealthFor(a, opts = {}) {
  const base = { id: a.id, name: a.name, slug: a.slug, color: a.color, callback_url: a.callback_url };
  let httpStatus = 0, raw = '', r;
  try {
    const resp = await fetch(a.callback_url.replace(/\/$/, '') + '/api/hooks/koraHealth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': a.api_key },
      body: JSON.stringify(opts.drift ? { drift: true } : {}),
      signal: AbortSignal.timeout(opts.drift ? 150000 : 20000),
    });
    httpStatus = resp.status;
    raw = await resp.text();
    if ((resp.headers.get('content-type') || '').includes('application/json')) {
      try { r = JSON.parse(raw); } catch (_) { r = null; }
    }
  } catch (err) {
    return { ...base, ok: false, error: 'Could not reach that studio (' + err.message + ').' };
  }
  if (!r) {
    const looksLikeAnErrorPage = /^\s*<(!doctype|html)/i.test(raw);
    const error = httpStatus === 404
      ? 'That studio is on an older build that does not have this endpoint yet.'
      : looksLikeAnErrorPage
        ? 'That studio returned a web page instead of an answer (HTTP ' + httpStatus + ') -- probably restarting.'
        : 'That studio gave an unreadable reply (HTTP ' + httpStatus + ').';
    return { ...base, ok: false, error };
  }
  if (!r.ok) return { ...base, ok: false, error: r.reason || 'That studio refused the request.' };
  return { ...base, ok: true, badCount7d: r.badCount7d || 0, bad: r.bad || [], driftStale: r.driftStale || [] };
}

// The daily check (2am since 2026-12-29, was 5pm): ask every studio, keep the reading, push to
// admins who can open Kora Health when it gets worse (lib/koraAlert.js).
async function koraHealthCheckAll() {
  const client = await pool.connect();
  try {
    const got = (await client.query('SELECT pg_try_advisory_lock($1) AS ok', [koraAlert.LOCK_KEY])).rows[0];
    if (!got || !got.ok) return;
    try {
      const apps = (await client.query(`SELECT id, name, slug, color, api_key, callback_url FROM apps WHERE callback_url IS NOT NULL AND callback_url <> '' ORDER BY name`)).rows;
      for (const a of apps) {
        const h = await koraHealthFor(a, { drift: true });
        if (!h.ok) continue;   // unreachable is the uptime monitor's job
        const prev = (await client.query(`SELECT stale_count AS "staleCount", bad_count AS "badCount", last_stale_alert_at AS "lastStaleAlertAt" FROM kora_health_state WHERE app_id=$1`, [a.id])).rows[0] || null;
        const d = koraAlert.decide(prev, { staleCount: h.driftStale.length, badCount: h.badCount7d }, Date.now(), a.name);
        await client.query(`INSERT INTO kora_health_state (app_id, stale_count, bad_count, stale_topics, checked_at, last_stale_alert_at)
            VALUES ($1,$2,$3,$4,NOW(), CASE WHEN $5 THEN NOW() ELSE NULL END)
          ON CONFLICT (app_id) DO UPDATE SET stale_count=$2, bad_count=$3, stale_topics=$4, checked_at=NOW(),
            last_stale_alert_at = CASE WHEN $5 THEN NOW() WHEN $2 = 0 THEN NULL ELSE kora_health_state.last_stale_alert_at END`,
          [a.id, h.driftStale.length, h.badCount7d, h.driftStale.join(', ').slice(0, 2000), d.staleAlerted]);
        for (const al of d.alerts) {
          console.log('[kora health] alert', a.name, al.kind, al.title);
          await pushToAdmins(al.title, al.body, '/#korahealth', 'kora', a.callback_url).catch(() => {});
        }
      }
    } finally { await client.query('SELECT pg_advisory_unlock($1)', [koraAlert.LOCK_KEY]).catch(() => {}); }
  } catch (e) { console.error('[kora health] check:', e.message); }
  finally { client.release(); }
}

app.get('/api/koraHealth', requireAdmin, async (req, res) => {
  try {
    // The menu badge: the last daily reading, no calls to the studios.
    if (req.query.summary) {
      const sq = await pool.query(
        `SELECT COALESCE(SUM(k.stale_count),0)::int AS stale, COALESCE(SUM(k.bad_count),0)::int AS bad,
                COUNT(*) FILTER (WHERE k.stale_count > 0 OR k.bad_count > 0)::int AS studios
           FROM kora_health_state k JOIN apps a ON a.id = k.app_id
          WHERE a.callback_url IS NOT NULL AND a.callback_url <> ''
          ${bridgeScope(req) ? `AND ${HOST_SQL('a.callback_url')} = ANY($1)` : ''}`,
        bridgeScope(req) ? [bridgeScope(req)] : []);
      return res.json({ ok: true, ...sq.rows[0] });
    }
    const q = await pool.query(
      `SELECT id, name, slug, color, api_key, callback_url FROM apps
        WHERE callback_url IS NOT NULL AND callback_url <> ''
        ${bridgeScope(req) ? `AND ${HOST_SQL('callback_url')} = ANY($1)` : ''} ORDER BY name`,
      bridgeScope(req) ? [bridgeScope(req)] : []
    );
    // Bad answers live; help-docs drift from the last 2 a.m. reading, so opening
    // this page never sets off the heavy scan on a studio.
    const st = new Map((await pool.query(`SELECT app_id, stale_topics, checked_at FROM kora_health_state`)).rows.map(r => [r.app_id, r]));
    const apps = (await Promise.all(q.rows.map(a => koraHealthFor(a)))).map(({ callback_url, ...x }) => {
      const s = st.get(x.id);
      return x.ok ? { ...x, driftStale: s && s.stale_topics ? String(s.stale_topics).split(', ').filter(Boolean) : [], driftCheckedAt: s ? s.checked_at : null } : x;
    });
    res.json({ ok: true, apps });
  } catch (e) {
    console.error('[koraHealth]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// The "view full chat" link on a flagged answer -- same per-app lookup as
// koraHealth, then a second call to that one spawn's /hooks/koraChatDetail.
app.get('/api/koraHealth/chat', requireAdmin, async (req, res) => {
  try {
    const appId = parseInt(req.query.appId, 10);
    const sessionId = parseInt(req.query.sessionId, 10);
    if (!appId || !sessionId) return res.json({ ok: false, reason: 'appId and sessionId required' });

    const a = (await pool.query('SELECT id, name, callback_url, api_key FROM apps WHERE id=$1', [appId])).rows[0];
    if (!a || !a.callback_url) return res.json({ ok: false, reason: 'That app has no callback URL registered.' });
    const scope = bridgeScope(req);
    if (scope && !scope.includes(hostOf(a.callback_url))) return res.status(404).json({ ok: false, reason: 'Not found' });

    let httpStatus = 0, raw = '', r;
    try {
      const resp = await fetch(a.callback_url.replace(/\/$/, '') + '/api/hooks/koraChatDetail', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': a.api_key },
        body: JSON.stringify({ sessionId }),
      });
      httpStatus = resp.status;
      raw = await resp.text();
      if ((resp.headers.get('content-type') || '').includes('application/json')) {
        try { r = JSON.parse(raw); } catch (_) { r = null; }
      }
    } catch (err) {
      return res.json({ ok: false, reason: 'Could not reach that studio (' + err.message + ').' });
    }
    if (!r) {
      const looksLikeAnErrorPage = /^\s*<(!doctype|html)/i.test(raw);
      const reason = httpStatus === 404
        ? 'That studio is on an older build that does not have this endpoint yet.'
        : looksLikeAnErrorPage
          ? 'That studio returned a web page instead of an answer (HTTP ' + httpStatus + ') -- probably restarting.'
          : 'That studio gave an unreadable reply (HTTP ' + httpStatus + ').';
      return res.json({ ok: false, reason });
    }
    if (!r.ok) return res.json({ ok: false, reason: r.reason || 'That studio refused the request.' });
    res.json({ ok: true, appName: a.name, session: r.session, messages: r.messages });
  } catch (e) {
    console.error('[koraHealth/chat]', e.message);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Tenants Management ──────────────────────────────────────────────
// ── Kronara app directory: the list the mobile app reads ───────────────────
// Public and unauthenticated on purpose — the app reads it before anyone logs
// in, and it contains nothing that isn't already public (a studio's name and
// its public URL).
//
// Registered ahead of `app.get('*')`, which serves the dashboard SPA. That
// catch-all is exactly why the client also checks the response content type:
// before this route existed, a request here returned 200 text/html rather than
// a 404, so "endpoint missing" was indistinguishable from "here is the data"
// on status alone.
app.get('/api/tenants/directory', async (req, res) => {
  try {
    const result = await pool.query(
      // DISTINCT ON (base_url): one entry per studio deployment, keeping the
      // most recently seen. A studio can legitimately end up with two rows —
      // it changed its public code, or was registered by the billing flow under
      // one slug and announced itself under another — and showing the same
      // studio twice in the picker is worse than picking the fresher row.
      // The stale row still ages out via the 30-day filter below.
      `SELECT * FROM (
         SELECT DISTINCT ON (base_url)
                slug, name, member_name, base_url, member_url, logo_url, brand_color, last_seen_at
           FROM tenants
          WHERE COALESCE(listed, TRUE) = TRUE
            AND slug IS NOT NULL AND slug <> ''
            AND base_url IS NOT NULL AND base_url <> ''
            -- Drop spawns that have stopped checking in, so dead studios fall
            -- off on their own rather than lingering as broken entries.
            AND (last_seen_at IS NULL OR last_seen_at > NOW() - INTERVAL '30 days')
          ORDER BY base_url, last_seen_at DESC NULLS LAST
       ) d
       ORDER BY name ASC`
    );

    res.set('Cache-Control', 'public, max-age=300');
    res.json({
      updated: new Date().toISOString(),
      tenants: result.rows.map(r => ({
        code: r.slug,
        name: r.name,
        memberName: r.member_name || '',
        baseUrl: r.base_url,
        memberUrl: r.member_url || '',
        logoUrl: r.logo_url || '',
        brandColor: r.brand_color || '',
      })),
    });
  } catch(e) {
    console.error('[tenants/directory]', e);
    res.status(500).json({ ok: false, reason: 'Server error' });
  }
});

app.get('/api/tenants', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT t.*, a.name as app_name, a.slug as app_slug, a.color as app_color
       FROM tenants t LEFT JOIN apps a ON a.id=t.app_id
       ${bridgeScope(req) ? `WHERE ${HOST_SQL('t.base_url')} = ANY($1) OR ${HOST_SQL('t.member_url')} = ANY($1)` : ''}
       ORDER BY t.created_at DESC`,
      bridgeScope(req) ? [bridgeScope(req)] : []
    );
    res.json({ ok: true, tenants: result.rows });
  } catch(e) {
    console.error('[tenants]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/tenants', requireAdmin, async (req, res) => {
  try {
    const { name, slug, ownerEmail, appId, planName, notes } = req.body;
    if (!name) return res.json({ ok: false, reason: 'name required' });
    await pool.query(
      `INSERT INTO tenants (name, slug, owner_email, app_id, plan_name, notes)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [name, slug || null, ownerEmail || null, appId || null, planName || 'starter', notes || null]
    );
    res.json({ ok: true });
  } catch(e) {
    console.error('[tenants]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.patch('/api/tenants/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, slug, ownerEmail, appId, planName, stripeCustomerId, notes } = req.body;

    const sets = [];
    const params = [];
    let idx = 1;

    if (name !== undefined) { sets.push(`name=$${idx++}`); params.push(name); }
    if (slug !== undefined) { sets.push(`slug=$${idx++}`); params.push(slug); }
    if (ownerEmail !== undefined) { sets.push(`owner_email=$${idx++}`); params.push(ownerEmail); }
    if (appId !== undefined) { sets.push(`app_id=$${idx++}`); params.push(appId); }
    if (planName !== undefined) { sets.push(`plan_name=$${idx++}`); params.push(planName); }
    if (notes !== undefined) { sets.push(`notes=$${idx++}`); params.push(notes); }

    if (stripeCustomerId !== undefined) {
      sets.push(`stripe_customer_id=$${idx++}`);
      params.push(stripeCustomerId);
    }

    if (sets.length === 0) return res.json({ ok: false, reason: 'Nothing to update' });

    params.push(id);
    await pool.query(`UPDATE tenants SET ${sets.join(',')} WHERE id=$${idx}`, params);
    res.json({ ok: true });
  } catch(e) {
    console.error('[tenants]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Sync a tenant's billing info from their app's Stripe data
app.post('/api/tenants/:id/sync-stripe', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { stripeCustomerId } = req.body;

    if (!stripeCustomerId || !stripeCustomerId.startsWith('cus_'))
      return res.json({ ok: false, reason: 'Invalid Stripe customer ID' });

    // Update the tenant with the Stripe customer ID
    await pool.query(
      'UPDATE tenants SET stripe_customer_id=$1 WHERE id=$2',
      [stripeCustomerId, id]
    );

    res.json({ ok: true });
  } catch(e) {
    console.error('[sync-stripe]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.delete('/api/tenants/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM tenants WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch(e) {
    console.error('[tenants]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Uptime monitor ──────────────────────────────────────────────────
// Checker + rules live in lib/uptime.js; this is the page's API and the seed.
const uptime = require('./lib/uptime');
const koraAlert = require('./lib/koraAlert');

// Spawns are checked at /api/known-features: public, no auth, no database,
// ~2.5 KB of static JSON. Their "/" also works but is the whole ~6.6 MB staff
// app — once a minute per site that is gigabytes a day for no extra signal.
const UPTIME_SPAWN_PATH = '/api/known-features';
const UPTIME_DEFAULT_ALERT_TO = 'admin@kronara.app';
// Where email buttons send a person: support inside the Kronara dashboard
// (behind its Cloudflare sign-in), not this app's own Railway address (Jud,
// 2026-11-25). DASHBOARD_URL stays this app's own address for the uptime
// self-check below, which can't pass the dashboard's sign-in.
function dashboardLinkUrl() {
  const u = String(process.env.DASHBOARD_LINK_URL || '').replace(/\/+$/, '');
  return /^https:\/\//i.test(u) ? u : 'https://dashboard.kronara.app/support';
}
function uptimeSelfUrl() {
  const u = String(process.env.DASHBOARD_URL || '').replace(/\/+$/, '');
  return /^https:\/\//i.test(u) ? u : 'https://support-dashboard-production-72c8.up.railway.app';
}
function uptimeSeedSites() {
  return [
    { name: 'Aradia (production)', url: 'https://aradiafitness.app' + UPTIME_SPAWN_PATH },
    { name: 'Staging',             url: 'https://staging.kronara.app' + UPTIME_SPAWN_PATH },
    { name: 'Demo',                url: 'https://demo.kronara.app' + UPTIME_SPAWN_PATH },
    { name: 'Support dashboard',   url: uptimeSelfUrl() + '/health' },
  ];
}
async function getUptimeAlertTo() {
  const r = await pool.query(`SELECT value FROM uptime_settings WHERE key='alert_to'`).catch(() => ({ rows: [] }));
  const v = r.rows[0] ? String(r.rows[0].value || '').trim() : '';
  if (r.rows[0]) return v ? v.split(',').map(s => s.trim()).filter(Boolean) : null;  // saved empty = alerts off
  return (process.env.UPTIME_ALERT_EMAIL || UPTIME_DEFAULT_ALERT_TO).split(',').map(s => s.trim()).filter(Boolean);
}
const uptimeMonitor = uptime.createMonitor({
  pool, sendMail, getAlertTo: getUptimeAlertTo,
  // Every site at once, so only people who can open the Uptime page hear it
  // (pushToAdmins' page and studio-limit checks), and each can mute it.
  notify: ({ title, body }) => pushToAdmins(title, body, '/#uptime', 'uptime', null),
  dashboardUrl: uptimeSelfUrl(),
});

function uptimeUrlOk(u) {
  try { const x = new URL(String(u)); return x.protocol === 'https:' || x.protocol === 'http:'; } catch (e) { return false; }
}
// Every studio at once, so: not for someone the Kronara dashboard has limited
// to certain studios, and only for bridged people whose pages include it.
async function requireUptime(req, res, next) {
  await requireAdmin(req, res, () => {
    if (req.viaDashboard) {
      if (bridgeScope(req)) return res.status(404).json({ ok: false, reason: 'Not found' });
      const pages = String(req.headers['x-operator-pages'] || '').split(',').map(s => s.trim());
      if (req.headers['x-operator-role'] !== 'admin' && !pages.includes('uptime'))
        return res.status(403).json({ ok: false, reason: 'Not allowed' });
    }
    next();
  });
}

app.get('/api/uptime', requireUptime, async (req, res) => {
  try {
    if (req.query.summary) {
      // Menu badge: polled every minute from any page, so keep it to one cheap read.
      const r = await pool.query(`SELECT COUNT(*) AS n FROM uptime_sites WHERE status='down' AND NOT paused AND asleep_since IS NULL`);
      return res.json({ ok: true, down: parseInt(r.rows[0].n, 10) || 0 });
    }
    const sites = (await pool.query(`SELECT * FROM uptime_sites ORDER BY sort_order, id`)).rows;
    const stats = (await pool.query(`
      SELECT site_id,
             COUNT(*) FILTER (WHERE checked_at > NOW() - INTERVAL '24 hours')            AS total_24h,
             COUNT(*) FILTER (WHERE checked_at > NOW() - INTERVAL '24 hours' AND ok)     AS ok_24h,
             COUNT(*) FILTER (WHERE checked_at > NOW() - INTERVAL '7 days')              AS total_7d,
             COUNT(*) FILTER (WHERE checked_at > NOW() - INTERVAL '7 days' AND ok)       AS ok_7d,
             COUNT(*)                                                                    AS total_30d,
             COUNT(*) FILTER (WHERE ok)                                                  AS ok_30d
        FROM uptime_checks WHERE checked_at > NOW() - INTERVAL '30 days'
       GROUP BY site_id`)).rows;
    const hours = (await pool.query(`
      SELECT site_id, date_trunc('hour', checked_at) AS hour, COUNT(*) AS total, COUNT(*) FILTER (WHERE ok) AS ok
        FROM uptime_checks WHERE checked_at > NOW() - INTERVAL '24 hours'
       GROUP BY 1, 2`)).rows;
    const lastInc = (await pool.query(`
      SELECT DISTINCT ON (site_id) site_id, started_at, ended_at, error, status_code
        FROM uptime_incidents ORDER BY site_id, started_at DESC`)).rows;
    const statBy = new Map(stats.map(r => [r.site_id, r]));
    const incBy = new Map(lastInc.map(r => [r.site_id, r]));
    const now = Date.now();

    // Spawns the dashboard has heard from (directory + recent tickets) that
    // nobody is watching yet, offered as one-click adds on the page.
    const monitoredHosts = new Set(sites.map(s => hostOf(s.url)));
    const known = (await pool.query(`
      SELECT name, base_url AS url FROM tenants WHERE COALESCE(base_url,'') <> ''
      UNION ALL
      SELECT name, member_url FROM tenants WHERE member_url ~* '^https?://[^/]+/?$'
      UNION ALL
      SELECT MAX(COALESCE(NULLIF(spawn_name,''), spawn, '')), callback_url FROM tickets
       WHERE COALESCE(callback_url,'') <> '' AND created_at > NOW() - INTERVAL '90 days'
       GROUP BY callback_url`)).rows;
    const suggestions = [], seen = new Set();
    for (const k of known) {
      let origin; try { origin = new URL(k.url).origin; } catch (e) { continue; }
      const host = hostOf(origin);
      if (!host || /^(localhost|127\.|0\.0\.0\.0)/.test(host) || monitoredHosts.has(host) || seen.has(host)) continue;
      seen.add(host);
      suggestions.push({ name: k.name || host, url: origin + UPTIME_SPAWN_PATH });
    }

    const alertTo = await getUptimeAlertTo();
    res.json({
      ok: true,
      serverNow: new Date(now).toISOString(),
      intervalSeconds: Math.round(uptime.INTERVAL_MS / 1000),
      downAfter: uptime.DOWN_AFTER,
      alertTo: (alertTo || []).join(', '),
      emailConfigured: !!process.env.RESEND_API_KEY,
      suggestions,
      sites: sites.map(s => {
        const st = statBy.get(s.id) || {};
        const inc = incBy.get(s.id);
        return {
          id: s.id, name: s.name, url: s.url, paused: s.paused,
          asleepSince: s.asleep_since || null, waking: !!s.waking_since,
          status: s.status, statusSince: s.status_since,
          consecutiveFailures: s.consecutive_failures,
          lastCheckedAt: s.last_checked_at, lastOk: s.last_ok, lastStatusCode: s.last_status_code,
          lastResponseMs: s.last_response_ms, lastError: s.last_error,
          uptime: {
            h24: uptime.uptimePct(st.ok_24h, st.total_24h),
            d7: uptime.uptimePct(st.ok_7d, st.total_7d),
            d30: uptime.uptimePct(st.ok_30d, st.total_30d),
          },
          history: uptime.fillHourBuckets(hours.filter(h => h.site_id === s.id), now),
          lastIncident: inc ? {
            startedAt: inc.started_at, endedAt: inc.ended_at, error: inc.error,
            durationMs: (inc.ended_at ? new Date(inc.ended_at).getTime() : now) - new Date(inc.started_at).getTime(),
          } : null,
        };
      }),
    });
  } catch (e) {
    console.error('[uptime]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// Which studios the Kronara dashboard has put to sleep (Put to sleep / Wake,
// kronara-admin lib/uptimeSleep.js). Server to server, bridge secret only: it
// sends the whole list each time ({ hosts: [...] }), after every sleep/wake and
// every few minutes, so a missed call heals itself. A site whose host is in
// the list is asleep; one that drops out of it is waking (the catch-up build
// gets a grace period, lib/uptime.js sleepState).
app.post('/api/uptime/asleep', async (req, res) => {
  if (!bridgeTokenOk(req.headers['x-bridge-token'])) return res.status(401).json({ ok: false, reason: 'Invalid bridge token' });
  if (!req.body || !Array.isArray(req.body.hosts)) return res.status(400).json({ ok: false, reason: 'hosts must be a list' });
  try {
    const hosts = new Set(req.body.hosts.map(h => String(h || '').trim().toLowerCase()).filter(Boolean));
    const sites = (await pool.query(`SELECT id, url, asleep_since, waking_since FROM uptime_sites`)).rows;
    let asleep = 0, waking = 0;
    for (const s of sites) {
      if (hosts.has(hostOf(s.url))) {
        asleep++;
        if (s.asleep_since && !s.waking_since) continue;
        if (!s.asleep_since) {
          // The outage still open now is the sleep itself (it started when the
          // app was stopped): drop it and its failed checks rather than leave a
          // red "down 9h" on the card.
          const open = (await pool.query(`SELECT id, started_at FROM uptime_incidents WHERE site_id=$1 AND ended_at IS NULL`, [s.id])).rows[0];
          if (open) {
            await pool.query(`DELETE FROM uptime_checks WHERE site_id=$1 AND NOT ok AND checked_at >= $2`, [s.id, open.started_at]);
            await pool.query(`DELETE FROM uptime_incidents WHERE id=$1`, [open.id]);
          }
        }
        await pool.query(`UPDATE uptime_sites SET asleep_since=COALESCE(asleep_since, NOW()), waking_since=NULL,
                                 status='unknown', status_since=NULL, consecutive_failures=0, first_fail_at=NULL WHERE id=$1`, [s.id]);
      } else if (s.asleep_since && !s.waking_since) {
        waking++;
        await pool.query(`UPDATE uptime_sites SET waking_since=NOW() WHERE id=$1`, [s.id]);
      }
    }
    res.json({ ok: true, asleep, waking });
  } catch (e) {
    console.error('[uptime] asleep', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/uptime/sites', requireUptime, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 80);
    const url = String(req.body.url || '').trim();
    if (!name) return res.json({ ok: false, reason: 'Name required' });
    if (!uptimeUrlOk(url)) return res.json({ ok: false, reason: 'URL must start with http:// or https://' });
    const order = (await pool.query(`SELECT COALESCE(MAX(sort_order), -1) + 1 AS n FROM uptime_sites`)).rows[0].n;
    const row = (await pool.query(`INSERT INTO uptime_sites (name, url, sort_order) VALUES ($1,$2,$3) RETURNING id`, [name, url, order])).rows[0];
    uptimeMonitor.runOnce();   // first result now rather than in up to a minute
    res.json({ ok: true, id: row.id });
  } catch (e) {
    console.error('[uptime]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.patch('/api/uptime/sites/:id', requireUptime, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const cur = (await pool.query(`SELECT * FROM uptime_sites WHERE id=$1`, [id])).rows[0];
    if (!cur) return res.json({ ok: false, reason: 'Not found' });
    const sets = [], params = [id];
    if (req.body.name !== undefined) {
      const name = String(req.body.name || '').trim().slice(0, 80);
      if (!name) return res.json({ ok: false, reason: 'Name required' });
      params.push(name); sets.push(`name=$${params.length}`);
    }
    if (req.body.paused !== undefined) { params.push(!!req.body.paused); sets.push(`paused=$${params.length}`); }
    const urlChanged = req.body.url !== undefined && String(req.body.url).trim() !== cur.url;
    if (urlChanged) {
      const url = String(req.body.url).trim();
      if (!uptimeUrlOk(url)) return res.json({ ok: false, reason: 'URL must start with http:// or https://' });
      params.push(url); sets.push(`url=$${params.length}`);
      // A different address is a different thing being watched: start its
      // clock fresh, and close any outage that belonged to the old one.
      sets.push(`status='unknown'`, `status_since=NULL`, `consecutive_failures=0`, `first_fail_at=NULL`);
    }
    if (!sets.length) return res.json({ ok: true });
    await pool.query(`UPDATE uptime_sites SET ${sets.join(', ')} WHERE id=$1`, params);
    if (urlChanged) {
      await pool.query(`UPDATE uptime_incidents SET ended_at=NOW() WHERE site_id=$1 AND ended_at IS NULL`, [id]);
      uptimeMonitor.runOnce();
    }
    res.json({ ok: true });
  } catch (e) {
    console.error('[uptime]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.delete('/api/uptime/sites/:id', requireUptime, async (req, res) => {
  try {
    await pool.query(`DELETE FROM uptime_sites WHERE id=$1`, [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
  } catch (e) {
    console.error('[uptime]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

app.post('/api/uptime/settings', requireUptime, async (req, res) => {
  try {
    const list = String(req.body.alertTo || '').split(',').map(s => s.trim()).filter(Boolean);
    if (list.some(e => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e))) return res.json({ ok: false, reason: 'Enter valid email addresses, separated by commas' });
    await pool.query(`INSERT INTO uptime_settings (key, value) VALUES ('alert_to', $1)
                      ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, [list.join(', ')]);
    res.json({ ok: true });
  } catch (e) {
    console.error('[uptime]', e);
    res.json({ ok: false, reason: 'Server error' });
  }
});

// ── Inbound Email Webhook (Resend) ──────────────────────────────────
app.post('/api/inbound-email', async (req, res) => {
  try {
    const { from, subject, text } = req.body;
    if (!from || !text) return res.json({ ok: false });

    // Try to match to an existing ticket by the user's email
    const fromEmail = typeof from === 'string' ? from : from?.address || '';
    const tickets = await pool.query(
      `SELECT id FROM tickets WHERE from_email=$1 ORDER BY updated_at DESC LIMIT 1`,
      [fromEmail.toLowerCase()]
    );

    if (tickets.rows.length > 0) {
      const ticketId = tickets.rows[0].id;
      await pool.query(
        `INSERT INTO ticket_messages (ticket_id, sender_type, sender_name, sender_email, body, source)
         VALUES ($1,'user',$2,$3,$4,'email')`,
        [ticketId, fromEmail, fromEmail, text]
      );
      await pool.query(`UPDATE tickets SET updated_at=NOW(), status='open' WHERE id=$1`, [ticketId]);
    }

    res.json({ ok: true });
  } catch(e) {
    console.error('[inbound]', e);
    res.json({ ok: false });
  }
});

// ── Kicket support (2026-12-31) ────────────────────────────────────
// Its own database, inbox, live chat and Online switch; see lib/kicketSupport.js.
// Support people's profile photos, shown beside their replies in the studios'
// apps (public: customers see them). The id is made from the email, never the email.
app.get('/agent-photo/:id', async (req, res) => {
  try {
    const id = String(req.params.id || '');
    if (!/^[0-9a-f]{16}$/.test(id)) return res.status(404).end();
    const { photoId } = require('./lib/kicketSupport');
    const rows = (await pool.query(`SELECT email, photo FROM agent_profiles WHERE photo <> ''`).catch(() => ({ rows: [] }))).rows;
    const row = rows.find(r => photoId(r.email) === id);
    if (!row) return res.status(404).end();
    res.set('Cache-Control', 'public, max-age=3600');
    const m = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(row.photo);
    if (m) return res.type(m[1]).send(Buffer.from(m[2], 'base64'));
    if (/^https:\/\//.test(row.photo)) return res.redirect(302, row.photo);
    res.status(404).end();
  } catch (e) { res.status(404).end(); }
});

require('./lib/kicketSupport').register(app, {
  pool, requireAdmin, sendMail, sendPush, pushReady: () => PUSH_READY,
  fromAddress: (name) => {
    const m = /<([^>]+)>/.exec(process.env.RESEND_FROM || '');
    return m ? name + ' <' + m[1] + '>' : undefined;
  },
});

// ── SPA Fallback ────────────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ───────────────────────────────────────────────────────────
const PORT = process.env.PORT || 4500;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Support Dashboard running on port ${PORT}`);
  initDB().then(() => {
    // UPTIME_MONITOR=off for a local run pointed at the real database, so it
    // doesn't check (and email) alongside production.
    if (String(process.env.UPTIME_MONITOR || '').toLowerCase() !== 'off') uptimeMonitor.start();
    // Kora health: once a day at 2am Edmonton time (koraAlert.RUN_HOUR / RUN_TZ).
    if (String(process.env.KORA_HEALTH_ALERTS || '').toLowerCase() !== 'off') {
      const next = () => setTimeout(() => { koraHealthCheckAll().finally(next); }, koraAlert.msUntilNextRun());
      next();
    }
  }).catch(e => {
    console.error('Failed to initialize database:', e);
  });
});
