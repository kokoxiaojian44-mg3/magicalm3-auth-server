const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.JWT_SECRET) {
  console.warn('[WARN] JWT_SECRET not set; using ephemeral secret for this process.');
}
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

app.use(cors());
app.use(express.json());
app.use((req, _res, next) => {
  if (req.url !== '/api/auth/validate') {
    console.log(`[API] ${req.method} ${req.url}`);
  }
  next();
});

function loadData() {
  if (!fs.existsSync(DATA_FILE)) {
    const adminPassHash = bcrypt.hashSync('admin123', 10);
    const initial = {
      users: [
        {
          id: 'u_admin',
          username: 'admin',
          passwordHash: adminPassHash,
          role: 'admin',
          status: 'active',
          expiresAt: '2099-12-31T23:59:59.000Z',
          deviceId: null,
          mustChangePassword: false,
          tokenVersion: 1
        }
      ],
      sessions: [],
      announcements: [],
      feedback: [],
      auditLogs: []
    };
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  parsed.users = Array.isArray(parsed.users) ? parsed.users : [];
  parsed.auditLogs = Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [];
  for (const u of parsed.users) {
    if (typeof u.tokenVersion !== 'number') u.tokenVersion = 1;
    if (typeof u.mustChangePassword !== 'boolean') u.mustChangePassword = false;
  }
  return parsed;
}

let dataWriteQueue = Promise.resolve();

function saveData(data) {
  const payload = JSON.stringify(data, null, 2);
  const tmp = `${DATA_FILE}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, payload);
  fs.renameSync(tmp, DATA_FILE);
}

function enqueueSaveData(data) {
  dataWriteQueue = dataWriteQueue.then(() => saveData(data)).catch((err) => {
    console.error('[DB Save Error]', err);
  });
  return dataWriteQueue;
}

function addAudit(db, entry) {
  db.auditLogs.unshift({
    id: `log_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    createdAt: new Date().toISOString(),
    ...entry
  });
  if (db.auditLogs.length > 500) db.auditLogs.length = 500;
}

function signSession(user, deviceId) {
  return jwt.sign(
    {
      sub: user.id,
      username: user.username,
      role: user.role,
      deviceId: deviceId || null,
      tv: user.tokenVersion || 1
    },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function verifyUserToken(token, db) {
  const payload = jwt.verify(token, JWT_SECRET);
  const user = db.users.find((u) => u.id === payload.sub);
  if (!user) return { ok: false, status: 401, error: 'Account not found' };
  if ((user.tokenVersion || 1) !== (payload.tv || 1)) {
    return { ok: false, status: 401, error: 'Session revoked' };
  }
  if (user.status !== 'active') {
    return { ok: false, status: 403, error: `Account ${user.status}` };
  }
  return { ok: true, user, payload };
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ ok: false, error: 'Missing token' });

  try {
    const db = loadData();
    const check = verifyUserToken(token, db);
    if (!check.ok) {
      return res.status(check.status).json({ ok: false, error: check.error });
    }
    req.user = check.user;
    req.tokenPayload = check.payload;
    req.db = db;
    next();
  } catch {
    return res.status(401).json({ ok: false, error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ ok: false, error: 'Admin access required' });
  }
  next();
}

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'magicalm3-auth-api' });
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password, deviceId, appMode } = req.body || {};
  const db = loadData();
  const user = db.users.find(
    (u) => u.username.toLowerCase() === String(username || '').toLowerCase()
  );

  if (!user || !bcrypt.compareSync(String(password || ''), user.passwordHash)) {
    return res.status(401).json({ ok: false, error: 'Invalid credentials' });
  }
  if (user.status !== 'active') {
    return res.status(403).json({ ok: false, error: `Account ${user.status}` });
  }
  if (user.expiresAt && new Date(user.expiresAt) < new Date()) {
    return res.status(403).json({ ok: false, isExpired: true, error: 'License expired' });
  }
  if (appMode === 'admin' && user.role !== 'admin') {
    return res.status(403).json({ ok: false, error: 'Admin mode requires admin role' });
  }

  if (deviceId && user.deviceId && user.deviceId !== deviceId && user.role !== 'admin') {
    return res.status(409).json({ ok: false, error: 'Account active on another device' });
  }
      if (deviceId && user.role !== 'admin' && !user.deviceId) {
      user.deviceId = deviceId;
    }
    user.tokenVersion = (typeof user.tokenVersion === 'number' ? user.tokenVersion : 1) + 1;
    user.activeDeviceId = deviceId || null;
    user.activeSessionAt = new Date().toISOString();

    const token = signSession(user, deviceId || null);
    await enqueueSaveData(db);

  const mustChange = Boolean(user.mustChangePassword);
  res.json({
    ok: true,
    token,
    sessionToken: token,
    mustChangePassword: mustChange,
    must_change_password: mustChange,
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
      status: user.status,
      account_status: user.status,
      expiresAt: user.expiresAt,
      expires_at: user.expiresAt,
      mustChangePassword: mustChange,
      must_change_password: mustChange
    }
  });
});

app.get('/api/auth/validate', authMiddleware, (req, res) => {
  const { user } = req;
  const expired = Boolean(user.expiresAt && new Date(user.expiresAt) < new Date());
  if (expired) {
    return res.status(403).json({ ok: false, valid: false, expired: true, isExpired: true, error: 'License expired' });
  }
  res.json({
    ok: true,
    valid: true,
    expired: false,
    isExpired: false,
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
      status: user.status,
      account_status: user.status,
      expiresAt: user.expiresAt,
      expires_at: user.expiresAt,
      mustChangePassword: Boolean(user.mustChangePassword),
      must_change_password: Boolean(user.mustChangePassword)
    }
  });
});

app.post('/api/auth/validate', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const token = bearerToken || req.body?.sessionToken;
  if (!token) {
    return res.status(401).json({ valid: false, reason: 'Session မရှိပါ။' });
  }

  try {
    const db = loadData();
    const check = verifyUserToken(token, db);
    if (!check.ok) {
      return res.status(check.status).json({ valid: false, reason: check.error });
    }
    const requestedUserId = req.body?.userId;
    if (requestedUserId && String(requestedUserId) !== String(check.user.id)) {
      return res.status(401).json({ valid: false, reason: 'Session user mismatch' });
    }
    const { user } = check;
    const expired = Boolean(user.expiresAt && new Date(user.expiresAt) < new Date());
    if (expired) {
      return res.status(403).json({
        valid: false,
        expired: true,
        isExpired: true,
        expiresAt: user.expiresAt || null,
        accountStatus: 'expired',
        reason: 'License expired'
      });
    }
    return res.json({
      valid: true,
      expired: false,
      isExpired: false,
      expiresAt: user.expiresAt || null,
      accountStatus: user.status,
      mustChangePassword: Boolean(user.mustChangePassword),
      userMeta: {
        account_status: user.status,
        expires_at: user.expiresAt || null
      }
    });
  } catch {
    return res.status(401).json({ valid: false, reason: 'Session မမှန်ကန်ပါ။' });
  }
});

app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (String(newPassword || '').length < 6) {
    return res.status(400).json({ ok: false, message: 'စကားဝှက်အသစ်သည် အနည်းဆုံး ၆ လုံး ရှိရပါမည်။' });
  }
  if (!bcrypt.compareSync(String(currentPassword || ''), req.user.passwordHash)) {
    return res.status(401).json({ ok: false, message: 'လက်ရှိ စကားဝှက် မမှန်ကန်ပါ။' });
  }

  req.user.passwordHash = bcrypt.hashSync(String(newPassword), 10);
  req.user.mustChangePassword = false;
  req.user.tokenVersion = (req.user.tokenVersion || 1) + 1;
  addAudit(req.db, {
    targetUsername: req.user.username,
    actorUsername: req.user.username,
    actionType: 'self_change',
    note: 'Password changed; sessions revoked'
  });
  await enqueueSaveData(req.db);

  res.json({ ok: true, message: 'စကားဝှက် ပြောင်းလဲပြီးပါပြီ။ လုံခြုံရေးအရ ပြန်လည်ဝင်ရောက်ပါ။' });
});

app.post('/api/admin/users', authMiddleware, requireAdmin, async (req, res) => {
  const { username, password, fullName, role = 'user', days = 30, mustChangePassword = true } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ ok: false, error: 'username and password required' });
  }
  const exists = req.db.users.some(
    (u) => u.username.toLowerCase() === String(username).toLowerCase()
  );
  if (exists) {
    return res.status(409).json({ ok: false, error: 'Username already exists' });
  }

  const validDays = Math.max(1, Math.min(365, Number(days) || 30));
  const expiresAt = new Date(Date.now() + validDays * 86400000).toISOString();
  const createdAt = new Date().toISOString();
  const newUser = {
    id: `u_${crypto.randomBytes(4).toString('hex')}`,
    username: String(username),
    fullName: String(fullName || username),
    passwordHash: bcrypt.hashSync(String(password), 10),
    role: role === 'admin' ? 'admin' : 'user',
    status: 'active',
    expiresAt,
    createdAt,
    deviceId: null,
    mustChangePassword: Boolean(mustChangePassword),
    tokenVersion: 1
  };

  req.db.users.push(newUser);
  addAudit(req.db, {
    targetUsername: newUser.username,
    actorUsername: req.user.username,
    actionType: 'admin_create',
    note: `Created (${validDays}d)`
  });
  await enqueueSaveData(req.db);

  res.status(201).json({
    ok: true,
    id: newUser.id,
    expiresAt: newUser.expiresAt,
    createdAt: newUser.createdAt,
    mustChangePassword: newUser.mustChangePassword,
    user: {
      id: newUser.id,
      username: newUser.username,
      fullName: newUser.fullName,
      role: newUser.role,
      status: newUser.status,
      account_status: newUser.status,
      expiresAt: newUser.expiresAt,
      expires_at: newUser.expiresAt,
      mustChangePassword: newUser.mustChangePassword
    }
  });
});

app.get('/api/admin/users', authMiddleware, requireAdmin, (req, res) => {
  const users = req.db.users.map((u) => ({
    id: u.id,
    username: u.username,
    fullName: u.fullName || u.username,
    role: u.role,
    status: u.status,
    account_status: u.status,
    expiresAt: u.expiresAt,
    expires_at: u.expiresAt,
    deviceId: u.deviceId,
    mustChangePassword: Boolean(u.mustChangePassword)
  }));
  res.json({ ok: true, users, auditLogs: req.db.auditLogs });
});

app.patch('/api/admin/users/:id', authMiddleware, requireAdmin, async (req, res) => {
  const user = req.db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ ok: false, error: 'User not found' });

  const {
    status,
    accountStatus,
    addDays,
    days,
    targetDate,
    expiresAt,
    resetDevice,
    newPassword,
    password,
    mustChangePassword
  } = req.body || {};
  let revoke = false;

  const nextStatus = status || accountStatus;
  if (nextStatus) {
    user.status = nextStatus;
    if (nextStatus === 'suspended' || nextStatus === 'disabled') revoke = true;
  }
  if (resetDevice) user.deviceId = null;

  const nextPassword = newPassword || password;
  if (nextPassword) {
    user.passwordHash = bcrypt.hashSync(String(nextPassword), 10);
    user.mustChangePassword = mustChangePassword !== undefined ? Boolean(mustChangePassword) : true;
    revoke = true;
  } else if (typeof mustChangePassword === 'boolean') {
    user.mustChangePassword = mustChangePassword;
  }

  const rawIso = String(expiresAt || '').trim();
  const rawDate = String(targetDate || '').trim();
  const addDaysNum = Number(addDays ?? days ?? 0);
  if (rawIso && Number.isFinite(new Date(rawIso).getTime())) {
    user.expiresAt = new Date(rawIso).toISOString();
  } else if (/^\d{4}-\d{2}-\d{2}$/.test(rawDate)) {
    const endOfDayMs = new Date(`${rawDate}T23:59:59.999`).getTime();
    if (Number.isFinite(endOfDayMs)) user.expiresAt = new Date(endOfDayMs).toISOString();
  } else if (addDaysNum > 0) {
    const base = Math.max(Date.now(), new Date(user.expiresAt || Date.now()).getTime() || Date.now());
    user.expiresAt = new Date(base + addDaysNum * 86400000).toISOString();
  }

  if (revoke) {
    user.tokenVersion = (user.tokenVersion || 1) + 1;
  }

  addAudit(req.db, {
    targetUsername: user.username,
    actorUsername: req.user.username,
    actionType: 'admin_patch',
    note: JSON.stringify({ status: nextStatus, addDays: addDaysNum || undefined, resetDevice, passwordReset: Boolean(nextPassword) })
  });
  await enqueueSaveData(req.db);

  res.json({
    ok: true,
    expires_at: user.expiresAt,
    expiresAt: user.expiresAt,
    account_status: user.status,
    user: {
      id: user.id,
      username: user.username,
      fullName: user.fullName || user.username,
      role: user.role,
      status: user.status,
      account_status: user.status,
      expiresAt: user.expiresAt,
      expires_at: user.expiresAt,
      deviceId: user.deviceId,
      mustChangePassword: Boolean(user.mustChangePassword)
    }
  });
});

app.delete('/api/admin/users/:id', authMiddleware, requireAdmin, async (req, res) => {
  const targetId = req.params.id;
  if (targetId === 'u_admin') {
    return res.status(400).json({ ok: false, error: 'Cannot delete admin account' });
  }

  const idx = req.db.users.findIndex((u) => u.id === targetId);
  if (idx === -1) {
    return res.status(404).json({ ok: false, error: 'User not found' });
  }

  const [removed] = req.db.users.splice(idx, 1);
  if (removed.role === 'admin') {
    req.db.users.splice(idx, 0, removed);
    return res.status(400).json({ ok: false, error: 'Cannot delete admin account' });
  }

  addAudit(req.db, {
    targetUsername: removed.username,
    actorUsername: req.user.username,
    actionType: 'admin_delete',
    note: `Deleted (${removed.id})`
  });
  await enqueueSaveData(req.db);

     res.json({ ok: true, deletedId: removed.id, username: removed.username });
  });

app.get('/api/admin/quick-notes', authMiddleware, requireAdmin, (req, res) => {
  const notes = Array.isArray(req.db.adminQuickNotes) ? req.db.adminQuickNotes : [];
  res.json({ ok: true, notes, updatedAt: req.db.adminQuickNotesUpdatedAt || null });
});

app.put('/api/admin/quick-notes', authMiddleware, requireAdmin, async (req, res) => {
  const notes = Array.isArray(req.body?.notes) ? req.body.notes : [];
  req.db.adminQuickNotes = notes;
  req.db.adminQuickNotesUpdatedAt = new Date().toISOString();
  await enqueueSaveData(req.db);
  res.json({ ok: true, count: notes.length, updatedAt: req.db.adminQuickNotesUpdatedAt });
});

app.get('/api/quick-notes/admin-sync', authMiddleware, (req, res) => {
  const notes = Array.isArray(req.db.adminQuickNotes) ? req.db.adminQuickNotes : [];
  res.json({ ok: true, notes, updatedAt: req.db.adminQuickNotesUpdatedAt || null });
});

app.listen(PORT, '0.0.0.0', () => {

  console.log(`Central Auth API running on http://127.0.0.1:${PORT}`);
});
