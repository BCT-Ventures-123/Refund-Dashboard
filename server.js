require('dotenv').config();
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const Razorpay = require('razorpay');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
app.set('trust proxy', 1);

const ADMIN_FILE = path.join(__dirname, 'admin.json');
const TICKETS_FILE = path.join(__dirname, 'tickets.json');

function readJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { return fallback; }
}
function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

if (!fs.existsSync(ADMIN_FILE)) {
  writeJSON(ADMIN_FILE, {
    username: process.env.DASHBOARD_USER || 'admin',
    password: process.env.DASHBOARD_PASS || 'admin123'
  });
}
if (!fs.existsSync(TICKETS_FILE)) {
  writeJSON(TICKETS_FILE, []);
}

app.use(session({
  secret: process.env.SESSION_SECRET || 'rfnd-dshbrd-s3cr3t-2024',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

app.use(express.json());
app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((user, done) => done(null, user));

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: 'https://refund.jaadudiet.com/auth/google/callback'
  }, (accessToken, refreshToken, profile, done) => {
    done(null, {
      role: 'executive',
      name: profile.displayName,
      email: profile.emails[0].value,
      photo: profile.photos?.[0]?.value || ''
    });
  }));
}

function requireAuth(req, res, next) {
  if (req.session?.user) return next();
  res.status(401).json({ error: 'Not authenticated' });
}
function requireAdmin(req, res, next) {
  if (req.session?.user?.role === 'admin') return next();
  res.status(403).json({ error: 'Admin access required' });
}

// --- Auth routes ---

app.post('/auth/admin-login', (req, res) => {
  const { username, password } = req.body;
  const admin = readJSON(ADMIN_FILE, {});
  if (username === admin.username && password === admin.password) {
    req.session.user = { role: 'admin', name: admin.username, email: process.env.ADMIN_EMAIL || '' };
    res.json({ success: true, user: req.session.user });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

app.get('/auth/google/check', (req, res) => {
  res.json({ configured: !!(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) });
});

app.get('/auth/google',
  passport.authenticate('google', { scope: ['profile', 'email'] })
);

app.get('/auth/google/callback',
  passport.authenticate('google', { failureRedirect: '/?error=google-auth-failed' }),
  (req, res) => {
    req.session.user = req.user;
    res.redirect('/');
  }
);

app.get('/auth/me', (req, res) => {
  if (req.session?.user) return res.json({ user: req.session.user });
  res.status(401).json({ error: 'Not authenticated' });
});

app.post('/auth/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

// --- Static files ---
app.use(express.static(path.join(__dirname, 'public')));

// --- Razorpay ---
const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});

// --- Payment APIs (all require auth) ---

app.get('/api/payments', requireAuth, async (req, res) => {
  try {
    const { from, to, count = 100, skip = 0 } = req.query;
    const options = { count: parseInt(count), skip: parseInt(skip) };
    if (from) options.from = parseInt(from);
    if (to) options.to = parseInt(to);
    const payments = await razorpay.payments.all(options);
    res.json(payments);
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

app.get('/api/payments/:id', requireAuth, async (req, res) => {
  try {
    const payment = await razorpay.payments.fetch(req.params.id);
    res.json(payment);
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

app.get('/api/payments/:id/refunds', requireAuth, async (req, res) => {
  try {
    const refunds = await razorpay.payments.fetchMultipleRefund(req.params.id);
    res.json(refunds);
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

app.post('/api/refund', requireAdmin, async (req, res) => {
  try {
    const { payment_id, amount, notes } = req.body;
    if (!payment_id) return res.status(400).json({ error: 'payment_id is required' });
    const refundOptions = {};
    if (amount) refundOptions.amount = Math.round(amount * 100);
    if (notes) refundOptions.notes = notes;
    const refund = await razorpay.payments.refund(payment_id, refundOptions);
    res.json({ success: true, refund });
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

app.post('/api/refund/bulk', requireAdmin, async (req, res) => {
  try {
    const { refunds } = req.body;
    if (!refunds || !Array.isArray(refunds)) {
      return res.status(400).json({ error: 'refunds array is required' });
    }
    const results = [];
    for (const item of refunds) {
      try {
        const refundOptions = {};
        if (item.amount) refundOptions.amount = Math.round(item.amount * 100);
        if (item.notes) refundOptions.notes = item.notes;
        const refund = await razorpay.payments.refund(item.payment_id, refundOptions);
        results.push({ payment_id: item.payment_id, success: true, refund });
      } catch (err) {
        results.push({ payment_id: item.payment_id, success: false, error: err.error?.description || err.message || "Razorpay request failed" });
      }
    }
    res.json({ results });
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

app.get('/api/refunds', requireAuth, async (req, res) => {
  try {
    const { from, to, count = 100, skip = 0 } = req.query;
    const options = { count: parseInt(count), skip: parseInt(skip) };
    if (from) options.from = parseInt(from);
    if (to) options.to = parseInt(to);
    const refunds = await razorpay.refunds.all(options);
    res.json(refunds);
  } catch (err) {
    res.status(err.statusCode || 500).json({ error: err.error?.description || err.message || "Razorpay request failed" });
  }
});

// --- Ticket APIs ---

app.post('/api/tickets', requireAuth, async (req, res) => {
  const { paymentIds, reason } = req.body;
  if (!paymentIds?.length) return res.status(400).json({ error: 'Select at least one payment' });
  if (!reason?.trim()) return res.status(400).json({ error: 'Reason is required' });

  const tickets = readJSON(TICKETS_FILE, []);
  const ticket = {
    id: crypto.randomUUID(),
    paymentIds,
    reason: reason.trim(),
    status: 'pending',
    createdBy: req.session.user.name,
    createdByEmail: req.session.user.email || '',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    adminNote: ''
  };
  tickets.unshift(ticket);
  writeJSON(TICKETS_FILE, tickets);
  sendTicketEmail(ticket);
  res.json({ success: true, ticket });
});

app.get('/api/tickets', requireAuth, (req, res) => {
  const tickets = readJSON(TICKETS_FILE, []);
  if (req.session.user.role === 'admin') return res.json({ tickets });
  const mine = tickets.filter(t => t.createdByEmail === req.session.user.email);
  res.json({ tickets: mine });
});

app.patch('/api/tickets/:id', requireAdmin, (req, res) => {
  const { status, adminNote } = req.body;
  const tickets = readJSON(TICKETS_FILE, []);
  const ticket = tickets.find(t => t.id === req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Ticket not found' });
  if (status) ticket.status = status;
  if (adminNote !== undefined) ticket.adminNote = adminNote;
  ticket.updatedAt = new Date().toISOString();
  writeJSON(TICKETS_FILE, tickets);
  res.json({ success: true, ticket });
});

// --- Admin settings ---

app.put('/api/admin/credentials', requireAdmin, (req, res) => {
  const { username, password, notifyEmail } = req.body;
  if (!username?.trim()) {
    return res.status(400).json({ error: 'Username is required' });
  }
  const admin = readJSON(ADMIN_FILE, {});
  admin.username = username.trim();
  if (password?.trim()) admin.password = password.trim();
  if (notifyEmail !== undefined) admin.notifyEmail = notifyEmail.trim();
  writeJSON(ADMIN_FILE, admin);
  req.session.user.name = username.trim();
  res.json({ success: true });
});

app.get('/api/admin/credentials', requireAdmin, (req, res) => {
  const admin = readJSON(ADMIN_FILE, {});
  res.json({ username: admin.username, notifyEmail: admin.notifyEmail || '' });
});

// --- Email notifications ---

let transporter;
if (process.env.SMTP_USER && process.env.SMTP_PASS) {
  transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}

async function sendTicketEmail(ticket) {
  if (!transporter) return;
  const admin = readJSON(ADMIN_FILE, {});
  const toEmail = admin.notifyEmail || process.env.ADMIN_EMAIL;
  if (!toEmail) return;
  try {
    await transporter.sendMail({
      from: `"Refund Dashboard" <${process.env.SMTP_USER}>`,
      to: toEmail,
      subject: `Refund Request #${ticket.id.slice(0, 8)} — ${ticket.paymentIds.length} payment(s)`,
      html: `
        <div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:24px;">
          <h2 style="color:#3b82f6;margin-bottom:16px;">New Refund Request</h2>
          <table style="width:100%;border-collapse:collapse;">
            <tr><td style="padding:8px 0;color:#666;">Raised by</td><td style="padding:8px 0;font-weight:600;">${ticket.createdBy} (${ticket.createdByEmail})</td></tr>
            <tr><td style="padding:8px 0;color:#666;">Payments</td><td style="padding:8px 0;font-weight:600;">${ticket.paymentIds.length} payment(s)</td></tr>
            <tr><td style="padding:8px 0;color:#666;">Reason</td><td style="padding:8px 0;">${ticket.reason}</td></tr>
            <tr><td style="padding:8px 0;color:#666;">Time</td><td style="padding:8px 0;">${new Date(ticket.createdAt).toLocaleString('en-IN')}</td></tr>
          </table>
          <p style="margin-top:8px;font-size:13px;color:#888;">Payment IDs: ${ticket.paymentIds.join(', ')}</p>
          <a href="https://refund.jaadudiet.com" style="display:inline-block;margin-top:16px;padding:10px 24px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:6px;">Open Dashboard</a>
        </div>`
    });
  } catch (err) {
    console.error('Email notification failed:', err.message);
  }
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Refund Dashboard running at http://localhost:${PORT}`);
});
