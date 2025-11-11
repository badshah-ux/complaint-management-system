/**
 * app.js
 * Single-file College Complaint Management System (backend + frontend).
 *
 * Dependencies:
 *   npm install express sqlite3 bcrypt jsonwebtoken
 *
 * Run:
 *   node app.js
 *
 * Defaults:
 *   - Server: http://localhost:4000
 *   - DB: ./data/complaints.db (created automatically)
 *
 * Features:
 *   - Register / Login (JWT auth)
 *   - Submit complaint (students)
 *   - List user's complaints
 *   - Admin: view all complaints, change status, reply
 *   - Simple SPA frontend served from the same file
 *
 * NOTE: This is intentionally simple for a college project. For production:
 *   - Use HTTPS, stronger JWT secret, CSRF protection, validation, file uploads, pagination, logging etc.
 */

const express = require('express');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 4000;
const DB_FILE = process.env.DATABASE_FILE || path.join(__dirname, 'data', 'complaints.db');
const JWT_SECRET = process.env.JWT_SECRET || 'dev_jwt_secret_change_me';

// Ensure data directory
const dbDir = path.dirname(DB_FILE);
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });

// Open DB
const db = new sqlite3.Database(DB_FILE, (err) => {
  if (err) {
    console.error('Failed to open DB', err);
    process.exit(1);
  }
});

// Initialize schema
const initSql = `
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT DEFAULT 'student',
  created_at DATETIME DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS complaints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT DEFAULT 'open',
  reply TEXT,
  created_at DATETIME DEFAULT (datetime('now','localtime')),
  updated_at DATETIME,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
`;
db.exec(initSql, (err) => {
  if (err) console.error('DB init error:', err);
  else console.log('Database ready at', DB_FILE);
});

// Middleware
app.use(express.json());

// Simple auth middleware
function authRequired(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'Missing Authorization header' });
  const parts = header.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ error: 'Invalid Authorization header' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
function adminOnly(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Unauthorized' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ---------- API routes ----------

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, role } = req.body || {};
    if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
    const password_hash = await bcrypt.hash(password, 10);
    const stmt = `INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)`;
    db.run(stmt, [name, email, password_hash, role || 'student'], function (err) {
      if (err) {
        if (err.message && err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Email already exists' });
        console.error('Register DB error', err);
        return res.status(500).json({ error: 'DB error' });
      }
      const user = { id: this.lastID, name, email, role: role || 'student' };
      const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
      res.json({ user, token });
    });
  } catch (err) {
    console.error('Register error', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Missing fields' });
  const q = `SELECT id, name, email, password_hash, role FROM users WHERE email = ?`;
  db.get(q, [email], async (err, row) => {
    if (err) {
      console.error('Login DB error', err);
      return res.status(500).json({ error: 'DB error' });
    }
    if (!row) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const user = { id: row.id, name: row.name, email: row.email, role: row.role };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: '7d' });
    res.json({ user, token });
  });
});

// Create complaint
app.post('/api/complaints', authRequired, (req, res) => {
  const { title, description } = req.body || {};
  if (!title || !description) return res.status(400).json({ error: 'Missing fields' });
  const stmt = `INSERT INTO complaints (user_id, title, description) VALUES (?, ?, ?)`;
  db.run(stmt, [req.user.id, title, description], function (err) {
    if (err) {
      console.error('Create complaint DB error', err);
      return res.status(500).json({ error: 'DB error' });
    }
    db.get(`SELECT c.*, u.name as user_name, u.email as user_email FROM complaints c JOIN users u ON c.user_id = u.id WHERE c.id = ?`, [this.lastID], (err2, row) => {
      if (err2) { console.error(err2); return res.status(500).json({ error: 'DB error' }); }
      res.json(row);
    });
  });
});

// Get complaints: admin -> all, student -> own
app.get('/api/complaints', authRequired, (req, res) => {
  if (req.user.role === 'admin') {
    db.all(`SELECT c.*, u.name as user_name, u.email as user_email FROM complaints c JOIN users u ON c.user_id = u.id ORDER BY c.created_at DESC`, [], (err, rows) => {
      if (err) { console.error('Get complaints admin error', err); return res.status(500).json({ error: 'DB error' }); }
      res.json(rows);
    });
  } else {
    db.all(`SELECT c.*, u.name as user_name, u.email as user_email FROM complaints c JOIN users u ON c.user_id = u.id WHERE user_id = ? ORDER BY c.created_at DESC`, [req.user.id], (err, rows) => {
      if (err) { console.error('Get complaints user error', err); return res.status(500).json({ error: 'DB error' }); }
      res.json(rows);
    });
  }
});

// Update complaint (admin only)
app.patch('/api/complaints/:id', authRequired, adminOnly, (req, res) => {
  const { id } = req.params;
  const { status, reply } = req.body || {};
  const updated_at = new Date().toISOString();
  const stmt = `UPDATE complaints SET status = COALESCE(?, status), reply = COALESCE(?, reply), updated_at = ? WHERE id = ?`;
  db.run(stmt, [status, reply, updated_at, id], function (err) {
    if (err) { console.error('Update complaint error', err); return res.status(500).json({ error: 'DB error' }); }
    db.get(`SELECT c.*, u.name as user_name, u.email as user_email FROM complaints c JOIN users u ON c.user_id = u.id WHERE c.id = ?`, [id], (err2, row) => {
      if (err2) { console.error(err2); return res.status(500).json({ error: 'DB error' }); }
      res.json(row);
    });
  });
});

// Simple health
app.get('/api/health', (req, res) => res.json({ ok: true }));

// ---------- Frontend (served inline) ----------

/*
  Very small single-page app (vanilla JS).
  - Stores token & user in localStorage
  - Registers/logins
  - Submit complaint
  - View complaints
  - Admin features (if user.role === 'admin')
*/

app.get('/', (req, res) => {
  res.set('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>College Complaint Management</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial; background:#f3f4f6; margin:0; padding:0; }
  header { background:#0f172a; color:white; padding:10px 16px; display:flex; justify-content:space-between; align-items:center; }
  .container { max-width:900px; margin:24px auto; padding:16px; }
  .card { background:white; padding:12px; border-radius:8px; box-shadow:0 1px 3px rgba(0,0,0,0.08); margin-bottom:12px; }
  input, textarea { width:100%; padding:8px; border:1px solid #d1d5db; border-radius:6px; box-sizing:border-box; margin-top:6px; }
  button { padding:8px 12px; border-radius:6px; border:0; cursor:pointer; }
  .btn-primary { background:#2563eb; color:white; }
  .btn-ghost { background:#e5e7eb; color:#111827; }
  .row { display:flex; gap:8px; align-items:center; }
  .small { font-size:13px; color:#374151; }
  .status-open { color:#065f46; font-weight:600; background:#ecfdf5; padding:4px 8px; border-radius:999px; }
  .status-in_progress { color:#854d0e; font-weight:600; background:#fffbeb; padding:4px 8px; border-radius:999px; }
  .status-resolved { color:#0f172a; font-weight:600; background:#e6f4ff; padding:4px 8px; border-radius:999px; }
  .nav a { color:white; margin-right:12px; text-decoration:none; font-weight:600; }
  .muted { color:#6b7280; font-size:13px; }
</style>
</head>
<body>
  <header>
    <div><strong>College Complaints</strong></div>
    <nav class="nav" id="topNav"></nav>
  </header>

  <div class="container" id="app">
    <!-- JS SPA will render here -->
  </div>

<script>
/* --- tiny SPA state & helpers --- */
const API_BASE = '/api';
function setToken(t) { if(t){ localStorage.setItem('token', t); } else { localStorage.removeItem('token'); } }
function getToken(){ return localStorage.getItem('token'); }
function setUser(u){ if(u) localStorage.setItem('user', JSON.stringify(u)); else localStorage.removeItem('user'); }
function getUser(){ try { return JSON.parse(localStorage.getItem('user')); } catch (e) { return null; } }
function authHeaders(){ const t = getToken(); return t ? { 'Authorization': 'Bearer ' + t, 'Content-Type':'application/json' } : { 'Content-Type':'application/json' }; }

function showNav(){
  const nav = document.getElementById('topNav');
  const user = getUser();
  nav.innerHTML = '';
  if(user){
    nav.innerHTML = '<a href="#" onclick="gotoHome()">Home</a>' + 
                    '<a href="#" onclick="gotoSubmit()">Submit</a>' +
                    (user.role === 'admin' ? '<a href="#" onclick="gotoAdmin()">Admin</a>' : '') +
                    '<a href="#" onclick="logout()">Logout</a>';
  } else {
    nav.innerHTML = '<a href="#" onclick="gotoLogin()">Login</a><a href="#" onclick="gotoRegister()">Register</a>';
  }
}

/* navigation */
function gotoHome(){ renderComplaints(); }
function gotoLogin(){ renderLogin(); }
function gotoRegister(){ renderRegister(); }
function gotoSubmit(){ renderSubmit(); }
function gotoAdmin(){ renderAdmin(); }
function logout(){ setToken(null); setUser(null); showNav(); renderLogin(); }

/* fetch wrapper */
async function fetchJson(url, opts = {}) {
  opts.headers = Object.assign({}, opts.headers || {}, authHeaders());
  if (opts.body && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
  const res = await fetch(url, opts);
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch(e){ data = text; }
  if (!res.ok) throw data;
  return data;
}

/* --- Views --- */

function mount(html){
  document.getElementById('app').innerHTML = html;
}

function renderLogin(message){
  mount(\`<div class="card" id="loginCard">
    <h2>Login</h2>
    <div id="msg" class="muted">\${message||''}</div>
    <div style="margin-top:10px">
      <label>Email</label>
      <input id="email" type="email" />
      <label>Password</label>
      <input id="password" type="password" />
      <div style="margin-top:10px" class="row">
        <button onclick="doLogin()" class="btn-primary">Login</button>
        <button class="btn-ghost" onclick="gotoRegister()">Register</button>
      </div>
    </div>
  </div>\`);
}

async function doLogin(){
  const email = document.getElementById('email').value.trim();
  const password = document.getElementById('password').value;
  try {
    const res = await fetchJson(API_BASE + '/auth/login', { method:'POST', body:{ email, password }});
    setToken(res.token); setUser(res.user);
    showNav(); gotoHome();
  } catch (e) {
    renderLogin('Login failed: ' + (e.error || JSON.stringify(e)));
  }
}

function renderRegister(message){
  mount(\`<div class="card">
    <h2>Register</h2>
    <div id="msg" class="muted">\${message||''}</div>
    <label>Full name</label>
    <input id="r_name" />
    <label>Email</label>
    <input id="r_email" />
    <label>Password</label>
    <input id="r_password" type="password" />
    <label>Role (student or admin)</label>
    <input id="r_role" placeholder="student" />
    <div style="margin-top:10px" class="row">
      <button onclick="doRegister()" class="btn-primary">Create account</button>
      <button class="btn-ghost" onclick="gotoLogin()">Back to login</button>
    </div>
  </div>\`);
}

async function doRegister(){
  const name = document.getElementById('r_name').value.trim();
  const email = document.getElementById('r_email').value.trim();
  const password = document.getElementById('r_password').value;
  const role = document.getElementById('r_role').value.trim() || 'student';
  try {
    const res = await fetchJson(API_BASE + '/auth/register', { method:'POST', body:{ name, email, password, role }});
    setToken(res.token); setUser(res.user); showNav(); gotoHome();
  } catch (e) {
    renderRegister('Registration failed: ' + (e.error || JSON.stringify(e)));
  }
}

function renderSubmit(msg){
  const user = getUser();
  if(!user){ renderLogin('Please login first'); return; }
  mount(\`<div class="card">
    <h2>Submit Complaint</h2>
    <div class="muted">\${msg||''}</div>
    <label>Title</label>
    <input id="c_title" />
    <label>Description</label>
    <textarea id="c_description" rows="6"></textarea>
    <div style="margin-top:10px" class="row">
      <button onclick="doSubmit()" class="btn-primary">Submit</button>
      <button class="btn-ghost" onclick="gotoHome()">Back</button>
    </div>
  </div>\`);
}

async function doSubmit(){
  const title = document.getElementById('c_title').value.trim();
  const description = document.getElementById('c_description').value.trim();
  if(!title || !description){ renderSubmit('Please fill both title and description'); return; }
  try {
    await fetchJson(API_BASE + '/complaints', { method:'POST', body:{ title, description }});
    renderSubmit('Submitted!'); setTimeout(gotoHome, 700);
  } catch (e) {
    renderSubmit('Submission failed: ' + (e.error || JSON.stringify(e)));
  }
}

async function renderComplaints(){
  const user = getUser();
  if(!user){ renderLogin('Please login or register'); return; }
  mount('<div class="card"><h2>Loading...</h2></div>');
  try {
    const list = await fetchJson(API_BASE + '/complaints', { method:'GET' });
    let html = '<div class="card"><h2>Your complaints</h2><div class="muted">Showing most recent first</div></div>';
    if(list.length === 0) html += '<div class="card">No complaints found. <a href="#" onclick="gotoSubmit()">Submit one</a>.</div>';
    list.forEach(c => {
      html += \`<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div><strong>\${escapeHtml(c.title)}</strong><div class="muted small">By: \${escapeHtml(c.user_name)} • \${escapeHtml(c.created_at)}</div></div>
          <div>\${renderStatusPill(c.status)}</div>
        </div>
        <div style="margin-top:8px">\${escapeHtml(c.description)}</div>
        \${c.reply ? '<div style="margin-top:8px;padding:8px;background:#f8fafc;border-radius:6px"><strong>Reply:</strong><div class="muted">'+escapeHtml(c.reply)+'</div></div>' : ''}
      </div>\`;
    });
    document.getElementById('app').innerHTML = html;
  } catch (e) {
    mount('<div class="card">Failed to load: ' + (e.error || JSON.stringify(e)) + '</div>');
  }
}

function escapeHtml(s){ if(!s) return ''; return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

function renderStatusPill(status){
  const map = { open:'<span class="status-open">OPEN</span>', in_progress:'<span class="status-in_progress">IN PROGRESS</span>', resolved:'<span class="status-resolved">RESOLVED</span>' };
  return map[status] || ('<span class="muted">'+escapeHtml(status)+'</span>');
}

async function renderAdmin(){
  const user = getUser();
  if(!user || user.role !== 'admin'){ mount('<div class="card">Admin only</div>'); return; }
  mount('<div class="card"><h2>Loading admin dashboard...</h2></div>');
  try {
    const list = await fetchJson(API_BASE + '/complaints', { method:'GET' });
    let html = '<div class="card"><h2>Admin Dashboard</h2><div class="muted">Manage complaints</div></div>';
    if(list.length === 0) html += '<div class="card">No complaints.</div>';
    list.forEach(c => {
      html += \`<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div>
            <strong>\${escapeHtml(c.title)}</strong>
            <div class="muted small">\${escapeHtml(c.user_name)} • \${escapeHtml(c.user_email)} • \${escapeHtml(c.created_at)}</div>
          </div>
          <div>\${renderStatusPill(c.status)}</div>
        </div>
        <div style="margin-top:8px">\${escapeHtml(c.description)}</div>
        \${c.reply ? '<div style="margin-top:8px;padding:8px;background:#f8fafc;border-radius:6px"><strong>Reply:</strong><div class="muted">'+escapeHtml(c.reply)+'</div></div>' : ''}
        <div style="margin-top:8px" class="row">
          <button onclick="adminSetStatus(\${c.id}, \\'in_progress\\')" class="btn-ghost">In Progress</button>
          <button onclick="adminSetStatus(\${c.id}, \\'resolved\\')" class="btn-ghost">Resolve</button>
          <button onclick="adminReply(\${c.id})" class="btn-primary">Reply</button>
        </div>
      </div>\`;
    });
    document.getElementById('app').innerHTML = html;
  } catch (e) {
    mount('<div class="card">Failed to load admin: ' + (e.error || JSON.stringify(e)) + '</div>');
  }
}

async function adminSetStatus(id, status){
  try {
    await fetchJson(API_BASE + '/complaints/' + id, { method:'PATCH', body:{ status }});
    renderAdmin();
  } catch (e) {
    alert('Update failed: ' + (e.error || JSON.stringify(e)));
  }
}

async function adminReply(id){
  const text = prompt('Enter reply text:');
  if(!text) return;
  try {
    await fetchJson(API_BASE + '/complaints/' + id, { method:'PATCH', body:{ reply: text, status: 'resolved' }});
    renderAdmin();
  } catch (e) {
    alert('Reply failed: ' + (e.error || JSON.stringify(e)));
  }
}

/* ---------- boot ---------- */
showNav();
if(getToken()) gotoHome(); else renderLogin('Welcome — please login or register.');

/* expose some functions to window for inline onclicks */
window.gotoHome = gotoHome;
window.gotoLogin = gotoLogin;
window.gotoRegister = gotoRegister;
window.gotoSubmit = gotoSubmit;
window.gotoAdmin = gotoAdmin;
window.doLogin = doLogin;
window.doRegister = doRegister;
window.doSubmit = doSubmit;
window.adminSetStatus = adminSetStatus;
window.adminReply = adminReply;

</script>
</body>
</html>`);
});

// Start server
app.listen(PORT, () => {
  console.log('Server running at http://localhost:' + PORT);
  console.log('Tip: create an admin by registering with role "admin" or update DB directly.');
});
