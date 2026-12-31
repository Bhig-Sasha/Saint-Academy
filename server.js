// ============================================================
// Saint Academy — API Server
// ============================================================

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const multer = require('multer');
const { rateLimit } = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

// ============================================================
// CONFIG & SAFETY
// ============================================================
const isProd = process.env.NODE_ENV === 'production';

const requiredEnv = ['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY'];
for (const key of requiredEnv) {
  if (!process.env[key]) {
    console.error(`Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

const TOKEN_SECRET =
  process.env.PORTAL_JWT_SECRET ||
  process.env.JWT_SECRET ||
  (isProd ? null : 'saint-academy-dev-secret-change-in-production');

if (!TOKEN_SECRET) {
  console.error('PORTAL_JWT_SECRET (or JWT_SECRET) is required in production');
  process.exit(1);
}

const CLIENT_URL = process.env.CLIENT_URL || (isProd ? null : '*');
const PORT = process.env.PORT || 10000;

// ============================================================
// CORS
// ============================================================
app.use(cors({
  origin: CLIENT_URL || '*',
  methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Authorization', 'Content-Type'],
  credentials: true
}));

app.use(express.json({ limit: '10mb' }));

// ─── TEMP DEBUG: list every registered route ───
app.get('/api/_debug/routes', (req, res) => {
  const routes = [];
  app._router.stack.forEach((m) => {
    if (m.route) {
      routes.push({
        methods: Object.keys(m.route.methods).map(x => x.toUpperCase()),
        path: m.route.path
      });
    }
  });
  res.json({
    env: process.env.NODE_ENV || 'development',
    count: routes.length,
    routes
  });
});

// ============================================================
// SUPABASE CLIENT
// ============================================================
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

// ============================================================
// ERROR HELPERS
// ============================================================
class AppError extends Error {
  constructor(message, status = 500, code = 'INTERNAL') {
    super(message);
    this.status = status;
    this.code = code;
    this.isOperational = true;
  }
}
function badRequest(msg) { return new AppError(msg, 400, 'BAD_REQUEST'); }
function unauthorized(msg) { return new AppError(msg || 'Unauthorized', 401, 'UNAUTHORIZED'); }
function forbidden(msg) { return new AppError(msg || 'Forbidden', 403, 'FORBIDDEN'); }
function notFound(msg) { return new AppError(msg || 'Not found', 404, 'NOT_FOUND'); }

// ============================================================
// JWT HELPERS
// ============================================================
function signPortalToken(payload, expiresInSeconds = 60 * 60 * 24) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({
    ...payload,
    iss: 'saint-academy-api',
    aud: 'saint-academy-portals',
    exp: Math.floor(Date.now() / 1000) + expiresInSeconds
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', TOKEN_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${signature}`;
}

function verifyPortalToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, signature] = parts;
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(`${header}.${body}`).digest('base64url');
  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload?.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

// ============================================================
// PASSWORD HELPERS
// ============================================================
async function verifyDbPassword(plainPassword, passwordHash) {
  if (!plainPassword || !passwordHash) return false;
  const { data, error } = await supabase.rpc('verify_password_hash', {
    plain_password: plainPassword, stored_hash: passwordHash
  });
  if (error) { console.error('verify_password_hash:', error.message); return false; }
  return data === true;
}

async function hashDbPassword(plainPassword) {
  const { data, error } = await supabase.rpc('hash_password', { plain_password: plainPassword });
  if (error) throw error;
  if (!data) throw new AppError('Password hashing failed', 500, 'HASH_FAILED');
  return data;
}

function stripPassword(row) { if (!row) return null; const { password_hash, ...safe } = row; return safe; }
const sanitizeParent = stripPassword;
const sanitizeStaff  = stripPassword;
const sanitizeUser   = stripPassword;

// ============================================================
// ROLE HELPERS
// ============================================================
function normalizeRole(role) { return String(role || '').trim().toLowerCase(); }

function resolvePortalRedirect(role) {
  const r = normalizeRole(role);
  if (r === 'bursar' || r === 'bursary') {
    return { portal: 'bursary', redirect_to: '/auth/au-home' };
  }
  return { portal: 'admin', redirect_to: '/admin/ad-dashboard' };
}

function isAdminRole(role) {
  const r = normalizeRole(role);
  return r === 'admin' || r === 'principal' || r === 'owner';
}

function isBursarRole(role) {
  const r = normalizeRole(role);
  return r === 'bursar' || r === 'bursary';
}

function isManagementRole(role) {
  return isAdminRole(role) || isBursarRole(role);
}

// ============================================================
// IDENTITY LOOKUP
// ============================================================
async function findIdentityByEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  if (!clean) return null;

  const { data: user } = await supabase.from('users').select('*').ilike('email', clean).maybeSingle();
  if (user) return { source: 'users', portal: 'staff', id: user.id, email: user.email, role: user.role, status: user.status, password_hash: user.password_hash, profile: sanitizeUser(user) };

  const { data: staff } = await supabase.from('staff').select('*').ilike('email', clean).maybeSingle();
  if (staff) return { source: 'staff', portal: 'staff', id: staff.id, email: staff.email, role: staff.role, status: staff.status, password_hash: staff.password_hash, profile: sanitizeStaff(staff) };

  const { data: parent } = await supabase.from('parents').select('*').ilike('email', clean).maybeSingle();
  if (parent) return { source: 'parents', portal: 'parent', id: parent.id, email: parent.email, role: 'parent', status: parent.status, password_hash: parent.password_hash, profile: sanitizeParent(parent) };

  return null;
}

// ============================================================
// AUTH MIDDLEWARE
// ============================================================
function extractBearerToken(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ')) throw unauthorized('Missing or invalid authorization header');
  return h.slice(7).trim();
}

async function requireParentAuth(req, res, next) {
  try {
    const payload = verifyPortalToken(extractBearerToken(req));
    if (!payload?.sub) throw unauthorized('Invalid or expired session token');
    if (payload.portal !== 'parent') throw forbidden('Parent Portal access only');

    const { data: parent, error } = await supabase.from('parents').select('*').eq('id', payload.sub).maybeSingle();
    if (error) throw error;
    if (!parent) throw forbidden('Parent profile not found');
    if (parent.status && parent.status.toLowerCase() !== 'active') throw forbidden(`Parent account is ${parent.status}`);

    req.parent = sanitizeParent(parent);
    next();
  } catch (err) { next(err instanceof AppError ? err : unauthorized(err.message)); }
}

async function requireStaffAuth(req, res, next) {
  try {
    const payload = verifyPortalToken(extractBearerToken(req));
    if (!payload?.sub) throw unauthorized('Invalid or expired session token');
    if (payload.portal !== 'staff') throw forbidden('Staff Portal access only');

    let profile = null;
    if (payload.source === 'users') {
      const { data, error } = await supabase.from('users').select('*').eq('id', payload.sub).maybeSingle();
      if (error) throw error;
      profile = data ? sanitizeUser(data) : null;
    } else {
      const { data, error } = await supabase.from('staff').select('*').eq('id', payload.sub).maybeSingle();
      if (error) throw error;
      profile = data ? sanitizeStaff(data) : null;
    }
    if (!profile) throw forbidden('Staff profile not found');
    if (profile.status && profile.status.toLowerCase() !== 'active') throw forbidden(`Account is currently ${profile.status}. Contact school administration.`);

    req.staff = profile;
    req.staffSource = payload.source || 'staff';
    req.staffId = profile.id;
    req.staffRole = profile.role || 'Teacher';
    next();
  } catch (err) { next(err instanceof AppError ? err : unauthorized(err.message)); }
}

function requireAdminAuth(req, res, next) {
  requireStaffAuth(req, res, (err) => {
    if (err) return next(err);
    if (!isAdminRole(req.staffRole)) return next(forbidden('Only the School Owner and Principal can access the Admin API'));
    next();
  });
}

function requireBursaryAuth(req, res, next) {
  requireStaffAuth(req, res, (err) => {
    if (err) return next(err);
    if (!isBursarRole(req.staffRole)) return next(forbidden('Only the Bursar can access the Bursary API'));
    next();
  });
}

function requireStaffPermission(permissionKey) {
  return (req, res, next) => {
    const perms = Array.isArray(req.staff?.permissions)
      ? req.staff.permissions
      : (typeof req.staff?.permissions === 'object' && req.staff.permissions !== null ? Object.values(req.staff.permissions) : []);
    if (isAdminRole(req.staff?.role) || perms.includes('*') || perms.includes(permissionKey)) return next();
    return next(forbidden(`Missing required permission: ${permissionKey}`));
  };
}

// ============================================================
// SHARED HELPERS
// ============================================================
async function assertStudentOwnership(parentId, studentId) {
  const { data: student, error } = await supabase.from('students')
    .select('*').eq('id', studentId).eq('parent_id', parentId).single();
  if (error || !student) throw notFound('Student not found or not linked to your account');
  return student;
}

function buildAudienceFilter(children = []) {
  const classes = [...new Set(children.map(c => `class:${c.class}`).filter(Boolean))];
  const levels = [...new Set(children.map(c => `level:${c.level}`).filter(Boolean))];
  return ['all', ...levels, ...classes];
}

async function resolveClassByIdOrCode(classIdOrCode) {
  const raw = String(classIdOrCode || '').trim();
  if (!raw) return null;
  const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(raw);
  if (isUuid) {
    const { data, error } = await supabase.from('classes').select('id, class_code, class_name, level, arm').eq('id', raw).maybeSingle();
    if (error) throw error;
    if (data) return data;
  }
  const { data: exact, error: exactErr } = await supabase.from('classes').select('id, class_code, class_name, level, arm').eq('class_code', raw).maybeSingle();
  if (exactErr) throw exactErr;
  if (exact) return exact;
  const { data: byCode, error: codeErr } = await supabase.from('classes').select('id, class_code, class_name, level, arm').ilike('class_code', raw).maybeSingle();
  if (codeErr) throw codeErr;
  return byCode || null;
}

async function getAssignedClassMeta(staffId) {
  const { data: assignments, error } = await supabase.from('staff_assignments')
    .select(`class_id, subject, assignment_type, classes:class_id (id, class_code, class_name, level, arm)`)
    .eq('staff_id', staffId);
  if (error) throw error;
  const list = assignments || [];
  return {
    assignments: list,
    classIds: [...new Set(list.map(a => a.class_id).filter(Boolean))],
    classCodes: [...new Set(list.map(a => a.classes?.class_code).filter(Boolean))]
  };
}

async function assertStaffOwnsClass(staffId, classIdOrCode) {
  const cls = await resolveClassByIdOrCode(classIdOrCode);
  if (!cls) throw notFound('Class not found');
  const { classIds, classCodes } = await getAssignedClassMeta(staffId);
  if (!classIds.includes(cls.id) && !classCodes.includes(cls.class_code)) throw forbidden('You are not assigned to this class');
  return cls;
}

function isValidDateString(str) { return str && /^\d{4}-\d{2}-\d{2}$/.test(str) && !Number.isNaN(Date.parse(str)); }
function todayISO() { return new Date().toISOString().slice(0, 10); }

function levelToSection(level) {
  const l = String(level || '').trim().toLowerCase();
  if (l.includes('nursery') || l.includes('pre')) return 'nursery';
  if (l.includes('primary') || l.includes('basic') || l.includes('pry')) return 'primary';
  if (l.includes('secondary') || l.includes('ss') || l.includes('jss')) return 'secondary';
  return 'other';
}

function normalizeSection(s) {
  const v = String(s || '').trim().toLowerCase();
  if (v === 'nursery') return 'Nursery';
  if (v === 'primary') return 'Primary';
  if (v === 'secondary') return 'Secondary';
  return null;
}

async function classCodesForSection(section) {
  const norm = normalizeSection(section);
  if (!norm) return null;
  const { data: classRows, error } = await supabase.from('classes').select('class_code, level');
  if (error) throw error;
  return (classRows || [])
    .filter(c => levelToSection(c.level) === norm.toLowerCase())
    .map(c => c.class_code)
    .filter(Boolean);
}

async function generateAdmissionNo() {
  const { count } = await supabase.from('students').select('id', { count: 'exact', head: true });
  const seq = String((count || 0) + 1).padStart(5, '0');
  return `SA/${new Date().getFullYear()}/${seq}`;
}
async function generateParentCode() {
  const { count } = await supabase.from('parents').select('id', { count: 'exact', head: true });
  return 'PAR-' + String((count || 0) + 1).padStart(4, '0');
}
async function generateStaffNo() {
  const { count } = await supabase.from('staff').select('id', { count: 'exact', head: true });
  return 'STF-' + String((count || 0) + 1).padStart(4, '0');
}

async function resolveSession(sessionId) {
  if (sessionId) {
    const { data, error } = await supabase.from('sessions').select('id, name, current').eq('id', sessionId).maybeSingle();
    if (error) throw error;
    if (!data) throw notFound('Session not found');
    return data;
  }
  const { data: current } = await supabase.from('sessions').select('id, name, current').eq('current', true).maybeSingle();
  if (current) return current;
  const { data: latest } = await supabase.from('sessions').select('id, name, current').order('name', { ascending: false }).limit(1).maybeSingle();
  return latest || null;
}

async function signedUrlFor(bucket, path, expiresIn = 3600) {
  if (!path) return null;
  try {
    const { data, error } = await supabase.storage.from(bucket).createSignedUrl(path, expiresIn);
    if (error || !data?.signedUrl) return null;
    return data.signedUrl;
  } catch { return null; }
}

function extractStoragePath(url, bucket) {
  if (!url) return null;
  const marker = `/storage/v1/object/public/${bucket}/`;
  const idx = String(url).indexOf(marker);
  if (idx !== -1) return String(url).slice(idx + marker.length);
  return null;
}

async function toSignedUrl(urlOrPath, bucket) {
  if (!urlOrPath) return null;
  if (String(urlOrPath).startsWith('http')) {
    const path = extractStoragePath(urlOrPath, bucket);
    if (path) return await signedUrlFor(bucket, path);
    return urlOrPath;
  }
  return await signedUrlFor(bucket, urlOrPath);
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 10,
  standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' }
});

// ============================================================
// HEALTH & PUBLIC
// ============================================================
app.get('/health', async (req, res) => {
  try {
    const { error } = await supabase.from('parents').select('id', { count: 'exact', head: true });
    if (error) throw error;
    res.json({ status: 'ok', school: 'Saint Academy', timestamp: new Date().toISOString() });
  } catch (err) { res.status(503).json({ error: err.message }); }
});

app.get('/api/school', (req, res) => {
  res.json({
    name: 'Saint Academy',
    motto: 'Excellence · Knowledge · Integrity',
    address: '123 Education Avenue, Lagos, Nigeria',
    phone: '+234 800 000 0000',
    email: 'info@saintacademy.edu.ng',
    session: '2026/2027'
  });
});

// ============================================================
// AUTH — CENTRAL LOGIN
// ============================================================
app.post('/api/auth/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) throw badRequest('Email and password are required');

    const identity = await findIdentityByEmail(email);
    if (!identity) throw unauthorized('Invalid email or password');
    if (identity.status && identity.status.toLowerCase() !== 'active') throw forbidden(`Account is currently ${identity.status}. Contact school administration.`);

    const ok = await verifyDbPassword(password, identity.password_hash);
    if (!ok) throw unauthorized('Invalid email or password');

    const { portal, redirect_to } = resolvePortalRedirect(identity.role);
    const accessToken = signPortalToken({ portal: identity.portal, sub: identity.id, role: identity.role || 'admin', source: identity.source });
    res.json({ access_token: accessToken, portal, staff_portal: identity.portal, role: identity.role, source: identity.source, redirect_to, user: identity.profile });
  } catch (err) { next(err); }
});

// ============================================================
// AUTH — MANAGEMENT LOGIN
// ============================================================
app.post('/api/auth/admin/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) throw badRequest('Email and password are required');

    const identity = await findIdentityByEmail(email);
    if (!identity) throw unauthorized('Invalid email or password');

    if (!isManagementRole(identity.role)) {
      throw forbidden('This login is for school management only (Owner, Principal or Bursar). Please use the staff portal to sign in.');
    }

    if (identity.status && identity.status.toLowerCase() !== 'active') {
      throw forbidden(`Account is currently ${identity.status}. Contact school administration.`);
    }

    const ok = await verifyDbPassword(password, identity.password_hash);
    if (!ok) throw unauthorized('Invalid email or password');

    const { portal, redirect_to } = resolvePortalRedirect(identity.role);
    const accessToken = signPortalToken({ portal: 'staff', sub: identity.id, role: identity.role, source: identity.source });

    res.json({
      access_token: accessToken,
      token_type: 'bearer',
      expires_in: 86400,
      portal,
      role: identity.role,
      source: identity.source,
      user: identity.profile,
      redirect_to
    });
  } catch (err) { next(err); }
});

app.post('/api/auth/parent/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) throw badRequest('Email and password are required');

    const { data: parent, error } = await supabase.from('parents').select('*').ilike('email', email).maybeSingle();
    if (error) throw error;
    if (!parent) throw unauthorized('Invalid email or password');
    if (parent.status && parent.status.toLowerCase() !== 'active') throw forbidden(`Parent account is ${parent.status}`);

    const isValid = await verifyDbPassword(password, parent.password_hash);
    if (!isValid) throw unauthorized('Invalid email or password');

    const accessToken = signPortalToken({ portal: 'parent', sub: parent.id, role: 'parent', source: 'parents' });
    res.json({ access_token: accessToken, portal: 'parent', redirect_to: '/parent/home', parent: sanitizeParent(parent) });
  } catch (err) { next(err); }
});

app.post('/api/auth/staff/login', loginLimiter, async (req, res, next) => {
  try {
    const identifier = String(req.body?.identifier || req.body?.email || req.body?.staff_id || '').trim();
    const password = String(req.body?.password || '');
    if (!identifier || !password) throw badRequest('Staff ID or email and password are required');

    const isEmail = identifier.includes('@');
    let q = supabase.from('staff').select('*');
    q = isEmail ? q.ilike('email', identifier.toLowerCase()) : q.ilike('staff_id', identifier);
    const { data: staff, error } = await q.maybeSingle();
    if (error) throw error;
    if (!staff) throw unauthorized('Invalid Staff ID, email, or password');
    if (staff.status && staff.status.toLowerCase() !== 'active') throw forbidden(`Staff account is currently ${staff.status}. Contact school administration.`);

    const isValid = await verifyDbPassword(password, staff.password_hash);
    if (!isValid) throw unauthorized('Invalid Staff ID, email, or password');

    const { portal, redirect_to } = resolvePortalRedirect(staff.role);
    const accessToken = signPortalToken({ portal: 'staff', sub: staff.id, role: staff.role || 'admin', source: 'staff' });
    res.json({ access_token: accessToken, portal, staff_portal: 'staff', role: staff.role || 'admin', source: 'staff', redirect_to, staff: sanitizeStaff(staff) });
  } catch (err) { next(err); }
});

app.post('/api/staff/resolve', async (req, res, next) => {
  try {
    const staffId = String(req.body?.staff_id || '').trim();
    if (!staffId) throw badRequest('staff_id is required');
    const { data, error } = await supabase.from('staff').select('email, status').ilike('staff_id', staffId).maybeSingle();
    if (error) throw error;
    if (!data || (data.status && data.status.toLowerCase() !== 'active')) throw notFound('Active staff account not found for this Staff ID');
    res.json({ email: data.email });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — SHARED
// ============================================================
app.get('/api/admin/me', requireAdminAuth, (req, res) => {
  const s = req.staff || {};
  res.json({ full_name: s.full_name || 'Administrator', role: s.role || 'Admin' });
});

app.get('/api/admin/sessions', requireAdminAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('sessions').select('id, name, current').order('name', { ascending: false });
    if (error) return res.json([]);
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/admin/notifications', requireAdminAuth, async (req, res, next) => {
  try {
    const notifications = [];

    const { data: anns } = await supabase.from('announcements')
      .select('id, title, category, published_at').in('audience', ['all', 'staff', 'admin'])
      .order('published_at', { ascending: false }).limit(5);
    for (const a of anns || []) {
      notifications.push({ title: a.title || 'Announcement', description: a.category ? `Announcement · ${a.category}` : 'Announcement', url: '/admin/announcements' });
    }

    const { count: unlinked } = await supabase.from('students').select('id', { count: 'exact', head: true }).is('parent_id', null);
    if ((unlinked || 0) > 0) {
      notifications.push({ title: `${unlinked} student${unlinked > 1 ? 's' : ''} without a linked parent`, description: 'Assign a parent from the Students page.', url: '/admin/students?filter=unlinked' });
    }

    const { count: pendingResults } = await supabase.from('academic_results').select('id', { count: 'exact', head: true }).eq('published', false);
    if ((pendingResults || 0) > 0) {
      notifications.push({ title: `${pendingResults} result${pendingResults > 1 ? 's' : ''} awaiting publication`, description: 'Review and publish pending results.', url: '/admin/reports' });
    }

    res.json(notifications);
  } catch (err) { next(err); }
});

app.get('/api/admin/search', requireAdminAuth, async (req, res, next) => {
  try {
    const q = String(req.query?.q || '').trim();
    if (!q) return res.json([]);
    const like = `%${q}%`;
    const results = [];

    const { data: students } = await supabase.from('students').select('id, full_name, admission_no, class')
      .or(`full_name.ilike.${like},admission_no.ilike.${like}`).limit(8);
    for (const s of students || []) {
      results.push({ title: s.full_name, description: `Student · ${s.class || '—'} · ${s.admission_no || '—'}`, url: `/admin/students/${s.id}` });
    }

    const { data: parents } = await supabase.from('parents').select('id, full_name, email, primary_phone')
      .or(`full_name.ilike.${like},email.ilike.${like},primary_phone.ilike.${like}`).limit(5);
    for (const p of parents || []) {
      results.push({ title: p.full_name, description: `Parent · ${p.primary_phone || p.email || '—'}`, url: `/admin/parents/${p.id}` });
    }

    const { data: staff } = await supabase.from('staff').select('id, full_name, role, email')
      .or(`full_name.ilike.${like},email.ilike.${like},staff_id.ilike.${like}`).limit(5);
    for (const t of staff || []) {
      results.push({ title: t.full_name, description: `Staff · ${t.role || 'Staff'}`, url: `/admin/staff/${t.id}` });
    }

    res.json(results);
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — DASHBOARD
// ============================================================
app.get('/api/admin/dashboard', requireAdminAuth, async (req, res, next) => {
  try {
    const sessionId = String(req.query?.session_id || '').trim() || null;
    const date = String(req.query?.date || '').trim() || todayISO();
    const section = String(req.query?.section || '').trim().toLowerCase();
    if (!isValidDateString(date)) throw badRequest('date must be YYYY-MM-DD');

    const { count: studentsCount } = await supabase.from('students').select('id', { count: 'exact', head: true });
    const { count: parentsCount } = await supabase.from('parents').select('id', { count: 'exact', head: true });
    const { count: staffCount } = await supabase.from('staff').select('id', { count: 'exact', head: true });
    const { count: classesCount } = await supabase.from('classes').select('id', { count: 'exact', head: true });

    const { data: attRows } = await supabase.from('attendance').select('status').eq('date', date).limit(5000);
    let attendance = null;
    if (attRows && attRows.length > 0) {
      const total = attRows.length;
      const present = attRows.filter(r => r.status === 'Present').length;
      const absent = attRows.filter(r => r.status === 'Absent').length;
      attendance = { rate: total > 0 ? Math.round((present / total) * 100) : 0, present, absent };
    }

    const { data: classRows } = await supabase.from('classes').select('id, class_code, level');
    const { data: studentRows } = await supabase.from('students').select('class');
    const classByCode = {};
    for (const c of classRows || []) if (c.class_code) classByCode[c.class_code] = c;

    const sectionBuckets = { Nursery: 0, Primary: 0, Secondary: 0 };
    for (const s of studentRows || []) {
      const cls = classByCode[s.class] || null;
      const bucket = cls ? levelToSection(cls.level) : 'other';
      if (bucket === 'nursery') sectionBuckets.Nursery += 1;
      else if (bucket === 'primary') sectionBuckets.Primary += 1;
      else if (bucket === 'secondary') sectionBuckets.Secondary += 1;
    }
    let distribution = Object.entries(sectionBuckets).map(([sec, count]) => ({ section: sec, count }));
    if (section) {
      const norm = normalizeSection(section);
      distribution = distribution.filter(d => d.section.toLowerCase() === (norm || '').toLowerCase());
    }

    const { count: assignedCount } = await supabase.from('assignments').select('id', { count: 'exact', head: true }).not('status', 'eq', 'archived');
    const { count: pendingReviews } = await supabase.from('assignments').select('id', { count: 'exact', head: true }).eq('status', 'Submitted');

    const activities = [];
    const { data: recentStudents } = await supabase.from('students').select('full_name, created_at').order('created_at', { ascending: false }).limit(3);
    for (const s of recentStudents || []) {
      activities.push({ title: 'New student admitted', description: s.full_name, when: s.created_at ? new Date(s.created_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '' });
    }
    const { data: recentParents } = await supabase.from('parents').select('full_name, created_at').order('created_at', { ascending: false }).limit(2);
    for (const p of recentParents || []) {
      activities.push({ title: 'Parent registered', description: p.full_name, when: p.created_at ? new Date(p.created_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '' });
    }

    res.json({
      students: studentsCount || 0,
      parents: parentsCount || 0,
      staff: staffCount || 0,
      classes: classesCount || 0,
      attendance,
      distribution,
      assignments: { assigned: assignedCount || 0, total: assignedCount || 0 },
      pending_reviews: pendingReviews || 0,
      activities
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/assignment-options', requireAdminAuth, async (req, res, next) => {
  try {
    const [{ data: staffRows }, { data: classRows }, { data: subjectRows }] = await Promise.all([
      supabase.from('staff').select('id, full_name, role').eq('status', 'Active').order('full_name'),
      supabase.from('classes').select('id, class_name, level').order('level').order('class_name'),
      supabase.from('subjects').select('id, name').order('name')
    ]);
    res.json({
      teachers: (staffRows || []).map(s => ({ id: s.id, name: s.full_name || 'Staff' })),
      classes:  (classRows || []).map(c => ({ id: c.id, name: c.class_name || 'Class' })),
      subjects: (subjectRows || []).map(s => ({ id: s.id, name: s.name || 'Subject' }))
    });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — STAFF ASSIGNMENTS
// ============================================================
app.post('/api/admin/staff-assignments', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const teacher_id = b.teacher_id || b.staff_id;
    const type = String(b.type || b.assignment_type || 'subject_teacher').toLowerCase();
    const class_id = b.class_id;
    const all_subjects = b.all_subjects === true || b.all_subjects === 'true';
    const subject_ids = Array.isArray(b.subject_ids) ? b.subject_ids
      : (b.subject_id ? [b.subject_id] : []);

    if (!teacher_id || !class_id) throw badRequest('teacher_id and class_id are required');
    if (!['subject_teacher', 'form_teacher'].includes(type)) {
      throw badRequest('type must be subject_teacher or form_teacher');
    }
    if (type === 'subject_teacher' && !all_subjects && subject_ids.length === 0) {
      throw badRequest('subject_ids is required for subject_teacher (or set all_subjects=true)');
    }
    if (type === 'form_teacher' && subject_ids.length > 0) {
      throw badRequest('subject_ids must not be provided for form_teacher');
    }

    const { data: staffRow, error: sErr } = await supabase
      .from('staff')
      .select('id, full_name')
      .eq('id', teacher_id)
      .maybeSingle();
    if (sErr) throw sErr;
    if (!staffRow) throw notFound('Teacher not found');

    const { data: classRow, error: cErr } = await supabase
      .from('classes')
      .select('id, class_code, class_name')
      .eq('id', class_id)
      .maybeSingle();
    if (cErr) throw cErr;
    if (!classRow) throw notFound('Class not found');

    if (type === 'form_teacher') {
      const { data: existingForm } = await supabase
        .from('staff_assignments')
        .select('id, staff_id')
        .eq('class_id', class_id)
        .eq('assignment_type', 'form_teacher')
        .maybeSingle();
      if (existingForm) {
        throw badRequest('This class already has a form teacher. Unassign the current one first.');
      }
      await supabase
        .from('staff')
        .update({ form_class: classRow.class_code })
        .eq('id', teacher_id);
    }

    // Resolve subject names — table stores subject as text, not subject_id
    const subjectNamesById = {};
    if (type === 'subject_teacher' && !all_subjects && subject_ids.length > 0) {
      const { data: subjRows, error: subErr } = await supabase
        .from('subjects')
        .select('id, name')
        .in('id', subject_ids);
      if (subErr) throw subErr;
      for (const s of subjRows || []) subjectNamesById[s.id] = s.name;
    }

    const rowsToInsert = [];
    if (type === 'form_teacher') {
      rowsToInsert.push({
        staff_id: teacher_id,
        class_id,
        subject: null,
        assignment_type: 'form_teacher'
      });
    } else if (all_subjects) {
      rowsToInsert.push({
        staff_id: teacher_id,
        class_id,
        subject: null, // null = all subjects for this class
        assignment_type: 'subject_teacher'
      });
    } else {
      for (const sid of subject_ids) {
        const name = subjectNamesById[sid];
        if (!name) throw badRequest(`Subject not found: ${sid}`);
        rowsToInsert.push({
          staff_id: teacher_id,
          class_id,
          subject: name,
          assignment_type: 'subject_teacher'
        });
      }
    }

    const inserted = [];
    for (const r of rowsToInsert) {
      let dupQuery = supabase
        .from('staff_assignments')
        .select('id')
        .eq('staff_id', r.staff_id)
        .eq('class_id', r.class_id)
        .eq('assignment_type', r.assignment_type);

      if (r.subject) dupQuery = dupQuery.eq('subject', r.subject);
      else dupQuery = dupQuery.is('subject', null);

      const { data: dup } = await dupQuery.maybeSingle();
      if (dup) continue;

      const { data, error } = await supabase
        .from('staff_assignments')
        .insert(r)
        .select()
        .single();
      if (error) throw error;
      inserted.push(data);
    }

    if (inserted.length === 0) throw badRequest('Assignment(s) already exist');

    res.status(201).json({
      ok: true,
      message: type === 'form_teacher' ? 'Form teacher assigned' : 'Subject teacher assigned',
      count: inserted.length,
      assignments: inserted,
      teacher: { id: staffRow.id, name: staffRow.full_name },
      class: { id: classRow.id, name: classRow.class_name, code: classRow.class_code }
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/staff-assignments', requireAdminAuth, async (req, res, next) => {
  try {
    // Real schema: no subject_id, no session_id
    const { data, error } = await supabase
      .from('staff_assignments')
      .select('id, staff_id, class_id, subject, assignment_type, created_at')
      .order('created_at', { ascending: false });
    if (error) throw error;

    const rows = data || [];
    const staffIds = [...new Set(rows.map(r => r.staff_id).filter(Boolean))];
    const classIds = [...new Set(rows.map(r => r.class_id).filter(Boolean))];

    const staffNameById = {};
    if (staffIds.length > 0) {
      const { data: staffRows } = await supabase.from('staff').select('id, full_name').in('id', staffIds);
      for (const s of staffRows || []) staffNameById[s.id] = s.full_name;
    }

    const classNameById = {};
    if (classIds.length > 0) {
      const { data: classRows } = await supabase.from('classes').select('id, class_name, class_code').in('id', classIds);
      for (const c of classRows || []) classNameById[c.id] = c.class_name || c.class_code;
    }

    res.json(rows.map(a => ({
      id: a.id,
      teacher_id: a.staff_id,
      teacher_name: staffNameById[a.staff_id] || null,
      class_id: a.class_id,
      class_name: classNameById[a.class_id] || null,
      type: a.assignment_type || 'subject_teacher',
      subject_id: null,
      subject_name: a.subject || null
    })));
  } catch (err) { next(err); }
});

app.delete('/api/admin/staff-assignments/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: row } = await supabase.from('staff_assignments').select('*').eq('id', req.params.id).maybeSingle();
    if (!row) throw notFound('Assignment not found');

    if (row.assignment_type === 'form_teacher') {
      await supabase.from('staff').update({ form_class: null }).eq('id', row.staff_id);
    }

    const { error } = await supabase.from('staff_assignments').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true, message: 'Assignment removed' });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — STUDENTS
// ============================================================
app.get('/api/admin/students/summary', requireAdminAuth, async (req, res, next) => {
  try {
    const sessionId = String(req.query?.session_id || '').trim() || null;
    const session = sessionId ? await resolveSession(sessionId) : await resolveSession(null);

    const { count: total } = await supabase.from('students').select('id', { count: 'exact', head: true });
    const { count: active } = await supabase.from('students').select('id', { count: 'exact', head: true }).eq('status', 'Active');

    let newAdmissions = 0;
    const yearStart = session?.name ? String(session.name).slice(0, 4) + '-01-01' : null;
    if (yearStart) {
      const { data: admissionRows } = await supabase.from('students').select('id, admission_date, created_at');
      newAdmissions = (admissionRows || []).filter(r => {
        const d = r.admission_date || (r.created_at ? String(r.created_at).slice(0, 10) : '');
        return d >= yearStart;
      }).length;
    }

    const { count: classes } = await supabase.from('classes').select('id', { count: 'exact', head: true });
    res.json({ total: total || 0, active: active || 0, new_admissions: newAdmissions, classes: classes || 0 });
  } catch (err) { next(err); }
});

app.get('/api/admin/students', requireAdminAuth, async (req, res, next) => {
  try {
    const q = String(req.query?.q || '').trim();
    const section = String(req.query?.section || '').trim().toLowerCase();
    const classId = String(req.query?.class_id || '').trim() || null;
    const page = Math.max(1, parseInt(req.query?.page || '1', 10) || 1);
    const pageSize = Math.min(200, Math.max(1, parseInt(req.query?.page_size || '25', 10) || 25));

    let classFilter = null;
    if (classId) {
      const { data: cls } = await supabase.from('classes').select('id, class_code').eq('id', classId).maybeSingle();
      if (cls) classFilter = cls.class_code;
    }

    let query = supabase.from('students').select('id, full_name, admission_no, class, level, status', { count: 'exact' });
    if (q) query = query.or(`full_name.ilike.%${q}%,admission_no.ilike.%${q}%`);
    if (classFilter) query = query.eq('class', classFilter);

    if (section) {
      const codesInSection = await classCodesForSection(section);
      if (!codesInSection || codesInSection.length === 0) return res.json({ items: [], total: 0 });
      query = query.in('class', codesInSection);
    }

    const from = (page - 1) * pageSize;
    const to = from + pageSize - 1;
    query = query.order('full_name', { ascending: true }).range(from, to);
    const { data, error, count } = await query;
    if (error) throw error;

    const codes = [...new Set((data || []).map(s => s.class).filter(Boolean))];
    const { data: classRows } = codes.length
      ? await supabase.from('classes').select('class_code, class_name').in('class_code', codes)
      : { data: [] };
    const nameByCode = {};
    for (const c of classRows || []) nameByCode[c.class_code] = c.class_name;

    res.json({
      items: (data || []).map(s => ({
        id: s.id, full_name: s.full_name, admission_no: s.admission_no,
        class_name: nameByCode[s.class] || s.class || '—', status: s.status || 'Active'
      })),
      total: count || 0
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/students/export', requireAdminAuth, async (req, res, next) => {
  try {
    const q = String(req.query?.q || '').trim();
    const section = String(req.query?.section || '').trim().toLowerCase();
    const classId = String(req.query?.class_id || '').trim() || null;

    let classFilter = null;
    if (classId) {
      const { data: cls } = await supabase.from('classes').select('class_code').eq('id', classId).maybeSingle();
      if (cls) classFilter = cls.class_code;
    }

    let query = supabase.from('students').select('id, full_name, admission_no, class, status, dob, gender').order('full_name');
    if (q) query = query.or(`full_name.ilike.%${q}%,admission_no.ilike.%${q}%`);
    if (classFilter) query = query.eq('class', classFilter);
    if (section) {
      const codesInSection = await classCodesForSection(section);
      if (!codesInSection || codesInSection.length === 0) {
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-students.csv"');
        return res.status(200).send('Full Name,Admission No,Class,Status,Gender,Date of Birth\r\n');
      }
      query = query.in('class', codesInSection);
    }

    const { data, error } = await query.limit(5000);
    if (error) throw error;

    const codes = [...new Set((data || []).map(s => s.class).filter(Boolean))];
    const { data: classRows } = codes.length
      ? await supabase.from('classes').select('class_code, class_name').in('class_code', codes)
      : { data: [] };
    const nameByCode = {};
    for (const c of classRows || []) nameByCode[c.class_code] = c.class_name;

    const header = ['Full Name', 'Admission No', 'Class', 'Status', 'Gender', 'Date of Birth'];
    const rows = (data || []).map(s => [
      s.full_name || '', s.admission_no || '', nameByCode[s.class] || s.class || '',
      s.status || 'Active', s.gender || '', s.dob ? String(s.dob).slice(0, 10) : ''
    ]);
    const esc = (v) => { const str = String(v ?? ''); return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str; };
    const csv = [header, ...rows].map(r => r.map(esc).join(',')).join('\r\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-students.csv"');
    res.status(200).send(csv);
  } catch (err) { next(err); }
});

app.get('/api/admin/students/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: student, error } = await supabase.from('students').select('*').eq('id', req.params.id).maybeSingle();
    if (error) throw error;
    if (!student) throw notFound('Student not found');

    let class_name = student.class || null;
    let class_teacher = null;
    let cls = null;
    const { data: clsRow } = await supabase.from('classes')
      .select('id, class_code, class_name, level').eq('class_code', student.class).maybeSingle();
    cls = clsRow;
    if (cls) {
      class_name = cls.class_name || class_name;
      const { data: formTeacher } = await supabase.from('staff_assignments')
        .select('staff:staff_id ( id, full_name )')
        .eq('class_id', cls.id).eq('assignment_type', 'form_teacher').maybeSingle();
      class_teacher = formTeacher?.staff?.full_name || null;
    }

    const subjects = [];
    if (cls?.id) {
      const { data: tt } = await supabase.from('timetable').select('subject').eq('class_id', cls.id);
      const seen = new Set();
      for (const t of tt || []) if (t.subject && !seen.has(t.subject)) { seen.add(t.subject); subjects.push(t.subject); }
    }

    let history = [];
    try {
      const { data: hist } = await supabase.from('student_history')
        .select('session, class_name').eq('student_id', student.id).order('session', { ascending: false });
      history = hist || [];
    } catch (_) {}

    let parent = null;
    if (student.parent_id) {
      const { data: p } = await supabase.from('parents')
        .select('id, full_name, primary_phone, email, relationship, status').eq('id', student.parent_id).maybeSingle();
      if (p) {
        parent = { name: p.full_name, phone: p.primary_phone || '', email: p.email || '', relationship: p.relationship || '', account_status: p.status || 'Active' };
      }
    }

    res.json({
      full_name: student.full_name,
      admission_no: student.admission_no,
      status: student.status || 'Active',
      photo_url: student.photo_url ? await toSignedUrl(student.photo_url, 'student-photos') : null,
      dob: student.dob ? String(student.dob).slice(0, 10) : null,
      gender: student.gender || null,
      admission_date: student.admission_date ? String(student.admission_date).slice(0, 10) : null,
      class_name: class_name || '—',
      class_teacher,
      session: student.session || null,
      subjects,
      history,
      parent
    });
  } catch (err) { next(err); }
});

app.post('/api/admin/students', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.full_name) throw badRequest('full_name is required');
    if (!b.class_id) throw badRequest('class_id is required');

    const gender = String(b.gender || '').trim();
    if (gender && !['Male', 'Female'].includes(gender)) throw badRequest('gender must be "Male" or "Female"');
    if (b.dob && !isValidDateString(String(b.dob).slice(0, 10))) throw badRequest('dob must be YYYY-MM-DD');
    if (b.admission_date && !isValidDateString(String(b.admission_date).slice(0, 10))) throw badRequest('admission_date must be YYYY-MM-DD');

    const { data: cls, error: cErr } = await supabase.from('classes')
      .select('id, class_code, class_name, level, capacity').eq('id', b.class_id).maybeSingle();
    if (cErr) throw cErr;
    if (!cls) throw notFound('Class not found');

    if (cls.capacity) {
      const { count: existing } = await supabase.from('students')
        .select('id', { count: 'exact', head: true }).eq('class', cls.class_code).eq('status', 'Active');
      if ((existing || 0) >= cls.capacity) throw badRequest(`Class "${cls.class_name}" is at capacity (${cls.capacity})`);
    }

    const session = b.session_id ? await resolveSession(b.session_id) : await resolveSession(null);

    let admission_no = String(b.admission_no || '').trim();
    if (!admission_no) admission_no = await generateAdmissionNo();

    let parent_id = null;
    if (b.parent_id) {
      const { data: p } = await supabase.from('parents').select('id').eq('id', b.parent_id).maybeSingle();
      if (!p) throw notFound('Parent not found');
      parent_id = p.id;
    } else if (b.parent_name || b.parent_phone || b.parent_email) {
      const email = String(b.parent_email || '').trim().toLowerCase();
      const phone = String(b.parent_phone || '').trim();
      let existing = null;
      if (email) {
        const { data } = await supabase.from('parents').select('id').ilike('email', email).maybeSingle();
        existing = data;
      }
      if (!existing && phone) {
        const { data } = await supabase.from('parents').select('id').eq('primary_phone', phone).maybeSingle();
        existing = data;
      }
      if (existing) parent_id = existing.id;
      else {
        const parentCode = await generateParentCode();
        const tempPassword = 'ChangeMe123!';
        const password_hash = await hashDbPassword(tempPassword);
        const { data: newParent, error: pErr } = await supabase.from('parents').insert({
          parent_id: parentCode,
          full_name: b.parent_name || 'Parent/Guardian',
          email: email || null,
          primary_phone: phone || null,
          relationship: b.relationship || 'Guardian',
          status: 'Active',
          password_hash
        }).select().single();
        if (pErr) throw pErr;
        parent_id = newParent.id;
      }
    }

    const insertPayload = {
      full_name: b.full_name, admission_no, class: cls.class_code,
      level: cls.level || null, status: 'Active', parent_id,
      dob: b.dob || null, gender: gender || null,
      admission_date: b.admission_date || todayISO()
    };
    if (b.photo_url) insertPayload.photo_url = b.photo_url;

    const { data: student, error: sErr } = await supabase.from('students').insert(insertPayload).select().single();
    if (sErr) throw sErr;

    res.status(201).json({
      ok: true, message: 'Student created',
      student: {
        id: student.id, full_name: student.full_name, admission_no: student.admission_no,
        class_name: cls.class_name, status: student.status || 'Active'
      },
      parent_id
    });
  } catch (err) { next(err); }
});

app.patch('/api/admin/students/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.full_name !== undefined) updates.full_name = b.full_name;
    if (b.dob !== undefined) {
      if (b.dob && !isValidDateString(String(b.dob).slice(0, 10))) throw badRequest('dob must be YYYY-MM-DD');
      updates.dob = b.dob ? String(b.dob).slice(0, 10) : null;
    }
    if (b.gender !== undefined) {
      const g = String(b.gender || '').trim();
      if (g && !['Male', 'Female'].includes(g)) throw badRequest('gender must be "Male" or "Female"');
      updates.gender = g || null;
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('students').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Student updated', student: data });
  } catch (err) { next(err); }
});

app.post('/api/admin/students/:id/class', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.class_id) throw badRequest('class_id is required');
    const { data: cls, error: cErr } = await supabase.from('classes')
      .select('id, class_code, class_name, level, capacity').eq('id', b.class_id).maybeSingle();
    if (cErr) throw cErr;
    if (!cls) throw notFound('Class not found');

    if (cls.capacity) {
      const { count: existing } = await supabase.from('students')
        .select('id', { count: 'exact', head: true }).eq('class', cls.class_code).eq('status', 'Active');
      if ((existing || 0) >= cls.capacity) throw badRequest(`Class "${cls.class_name}" is at capacity (${cls.capacity})`);
    }

    const { data: existing, error: eErr } = await supabase.from('students')
      .select('id, class').eq('id', req.params.id).maybeSingle();
    if (eErr) throw eErr;
    if (!existing) throw notFound('Student not found');

    const session = b.session_id ? await resolveSession(b.session_id) : await resolveSession(null);
    try {
      if (session?.name) {
        await supabase.from('student_history').insert({
          student_id: req.params.id, session: session.name, class_name: cls.class_name
        });
      }
    } catch (_) {}

    const { data, error } = await supabase.from('students')
      .update({ class: cls.class_code, level: cls.level || null }).eq('id', req.params.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Student class updated', student: { id: data.id, full_name: data.full_name, class_name: cls.class_name } });
  } catch (err) { next(err); }
});

app.post('/api/admin/students/:id/parent', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.parent_id) throw badRequest('parent_id is required');

    const { data: parent, error: pErr } = await supabase.from('parents')
      .select('id, full_name').eq('id', b.parent_id).maybeSingle();
    if (pErr) throw pErr;
    if (!parent) throw notFound('Parent not found');

    const { data: student, error: sErr } = await supabase.from('students')
      .select('id, full_name').eq('id', req.params.id).maybeSingle();
    if (sErr) throw sErr;
    if (!student) throw notFound('Student not found');

    const { data, error } = await supabase.from('students')
      .update({ parent_id: b.parent_id }).eq('id', req.params.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Parent linked to student', student: { id: data.id, full_name: data.full_name }, parent });
  } catch (err) { next(err); }
});

app.post('/api/admin/students/:id/deactivate', requireAdminAuth, async (req, res, next) => {
  try {
    const reason = String(req.body?.reason || '').trim();
    const { data, error } = await supabase.from('students').update({ status: 'Inactive' }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Student deactivated', reason: reason || null, student: { id: data.id, full_name: data.full_name, status: data.status } });
  } catch (err) { next(err); }
});

app.get('/api/admin/students/:id/academic-records', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: results, error } = await supabase.from('academic_results')
      .select(`id, session, term, ca_score, exam_score, total_score, grade, published, subjects:subject_id ( id, name )`)
      .eq('student_id', req.params.id)
      .order('session', { ascending: false }).order('term', { ascending: true });
    if (error) throw error;

    const grouped = {};
    for (const r of results || []) {
      const key = `${r.session}||${r.term}`;
      if (!grouped[key]) grouped[key] = { session: r.session, term: r.term, subjects: [] };
      grouped[key].subjects.push({
        name: r.subjects?.name || 'Subject', ca: r.ca_score, exam: r.exam_score,
        total: r.total_score, grade: r.grade, published: !!r.published
      });
    }
    res.json(Object.values(grouped).map(g => {
      const total = g.subjects.reduce((sum, s) => sum + (s.total || 0), 0);
      const avg = g.subjects.length ? Math.round(total / g.subjects.length) : 0;
      return { title: `${g.session} · ${g.term}`, description: `${g.subjects.length} subject${g.subjects.length !== 1 ? 's' : ''} · Average ${avg}%` };
    }));
  } catch (err) { next(err); }
});

app.get('/api/admin/parents', requireAdminAuth, async (req, res, next) => {
  try {
    const q = String(req.query?.q || '').trim();
    let query = supabase.from('parents').select('id, full_name, primary_phone, email').order('full_name');
    if (q) query = query.or(`full_name.ilike.%${q}%,email.ilike.%${q}%,primary_phone.ilike.%${q}%`);
    const { data, error } = await query.limit(50);
    if (error) throw error;
    res.json((data || []).map(p => ({ id: p.id, name: p.full_name, phone: p.primary_phone || '' })));
  } catch (err) { next(err); }
});

app.post('/api/admin/parents', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const email = String(b.email || '').trim().toLowerCase();
    if (!b.full_name) throw badRequest('full_name is required');
    if (!email) throw badRequest('email is required');

    const { data: exists } = await supabase.from('parents').select('id').ilike('email', email).maybeSingle();
    if (exists) throw badRequest('A parent with that email already exists');

    const parentCode = await generateParentCode();
    const plainPassword = String(b.password || 'ChangeMe123!');
    const password_hash = await hashDbPassword(plainPassword);

    const { data, error } = await supabase.from('parents').insert({
      parent_id: parentCode, title: b.title || null, full_name: b.full_name, email,
      gender: b.gender || null, dob: b.dob || null, relationship: b.relationship || null,
      occupation: b.occupation || null, address: b.address || null,
      primary_phone: b.primary_phone || null, alt_phone: b.alt_phone || null,
      whatsapp: b.whatsapp || null, preferred_contact: b.preferred_contact || 'SMS',
      status: 'Active', password_hash
    }).select().single();
    if (error) throw error;

    res.status(201).json({ ok: true, message: 'Parent created', ...sanitizeParent(data), temporary_password: b.password ? undefined : plainPassword });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — CLASSES
// ============================================================
app.get('/api/admin/classes', requireAdminAuth, async (req, res, next) => {
  try {
    const section = String(req.query?.section || '').trim().toLowerCase();

    const { data: classRows, error } = await supabase.from('classes')
      .select('id, class_code, class_name, level, arm, room, capacity, teacher_id, status')
      .order('level').order('class_name');
    if (error) throw error;

    let filtered = classRows || [];
    if (section) {
      const norm = normalizeSection(section);
      filtered = filtered.filter(c => levelToSection(c.level) === (norm || '').toLowerCase());
    }

    const { data: studentRows } = await supabase.from('students').select('class').eq('status', 'Active');
    const countByCode = {};
    for (const s of studentRows || []) if (s.class) countByCode[s.class] = (countByCode[s.class] || 0) + 1;

    const { data: teacherRows } = await supabase.from('staff').select('id, full_name');
    const teacherNameById = {};
    for (const t of teacherRows || []) teacherNameById[t.id] = t.full_name;

    const { data: formTeacherRows } = await supabase.from('staff_assignments')
      .select('class_id, staff:staff_id ( id, full_name )').eq('assignment_type', 'form_teacher');
    const formTeacherByClass = {};
    for (const ft of formTeacherRows || []) formTeacherByClass[ft.class_id] = ft.staff || null;

    res.json(filtered.map(c => {
      const ft = formTeacherByClass[c.id] || null;
      const teacherId = c.teacher_id || ft?.id || null;
      const teacherName = ft?.full_name || teacherNameById[teacherId] || null;
      return {
        id: c.id,
        name: c.class_name || c.name || 'Class',
        section: levelToSection(c.level),
        code: c.class_code || null,
        room: c.room || null,
        capacity: typeof c.capacity === 'number' ? c.capacity : null,
        student_count: countByCode[c.class_code] || 0,
        teacher_id: teacherId,
        teacher_name: teacherName,
        status: c.status || 'Active'
      };
    }));
  } catch (err) { next(err); }
});

app.post('/api/admin/classes', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name) throw badRequest('name is required');
    if (!b.section) throw badRequest('section is required');
    if (!b.code) throw badRequest('code is required');

    const sectionNorm = normalizeSection(b.section);
    if (!sectionNorm) throw badRequest('section must be Nursery, Primary or Secondary');

    const capacity = b.capacity !== undefined && b.capacity !== null ? Number(b.capacity) : null;
    if (capacity !== null && (Number.isNaN(capacity) || capacity < 0)) throw badRequest('capacity must be a non-negative number');

    const { data: dupCode } = await supabase.from('classes').select('id').ilike('class_code', b.code).maybeSingle();
    if (dupCode) throw badRequest('Class code already exists');

    const { data: dupName } = await supabase.from('classes').select('id')
      .ilike('class_name', b.name).ilike('level', sectionNorm).maybeSingle();
    if (dupName) throw badRequest('A class with that name already exists in this section');

    const payload = {
      class_code: b.code, class_name: b.name, level: sectionNorm,
      arm: b.arm || null, room: b.room || null,
      capacity, teacher_id: b.teacher_id || null,
      status: 'Active'
    };
    const { data, error } = await supabase.from('classes').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({
      ok: true, message: 'Class created',
      class: {
        id: data.id, name: data.class_name, section: levelToSection(data.level),
        code: data.class_code, room: data.room, capacity: data.capacity,
        student_count: 0, teacher_id: data.teacher_id || null, teacher_name: null, status: data.status || 'Active'
      }
    });
  } catch (err) { next(err); }
});

app.patch('/api/admin/classes/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const { data: existing } = await supabase.from('classes').select('*').eq('id', req.params.id).maybeSingle();
    if (!existing) throw notFound('Class not found');

    const updates = {};
    if (b.name !== undefined) updates.class_name = b.name;
    if (b.section !== undefined) {
      const sectionNorm = normalizeSection(b.section);
      if (!sectionNorm) throw badRequest('section must be Nursery, Primary or Secondary');
      updates.level = sectionNorm;
    }
    if (b.code !== undefined) {
      const { data: dupCode } = await supabase.from('classes').select('id').ilike('class_code', b.code).neq('id', req.params.id).maybeSingle();
      if (dupCode) throw badRequest('Class code already exists');
      updates.class_code = b.code;
    }
    if (b.room !== undefined) updates.room = b.room || null;
    if (b.capacity !== undefined) {
      const cap = b.capacity !== null ? Number(b.capacity) : null;
      if (cap !== null && (Number.isNaN(cap) || cap < 0)) throw badRequest('capacity must be a non-negative number');
      updates.capacity = cap;
    }
    if (b.teacher_id !== undefined) updates.teacher_id = b.teacher_id || null;
    if (b.status !== undefined) {
      if (!['Active', 'Inactive'].includes(b.status)) throw badRequest('status must be Active or Inactive');
      updates.status = b.status;
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('classes').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Class updated', class: { id: data.id, name: data.class_name, section: levelToSection(data.level), code: data.class_code, room: data.room, capacity: data.capacity, teacher_id: data.teacher_id || null, status: data.status || 'Active' } });
  } catch (err) { next(err); }
});

app.get('/api/admin/classes/:id/students', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: cls } = await supabase.from('classes').select('id, class_code, class_name, level').eq('id', req.params.id).maybeSingle();
    if (!cls) throw notFound('Class not found');

    const { data, error } = await supabase.from('students')
      .select('id, full_name, admission_no').eq('class', cls.class_code).order('full_name', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.post('/api/admin/classes/:id/deactivate', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: cls } = await supabase.from('classes').select('id, class_code, class_name').eq('id', req.params.id).maybeSingle();
    if (!cls) throw notFound('Class not found');

    const { count: active } = await supabase.from('students')
      .select('id', { count: 'exact', head: true }).eq('class', cls.class_code).eq('status', 'Active');
    if ((active || 0) > 0) throw badRequest(`Cannot deactivate: ${active} active student(s) still assigned to this class`);

    const { data, error } = await supabase.from('classes').update({ status: 'Inactive' }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Class deactivated', class: { id: data.id, name: data.class_name, status: data.status } });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — ATTENDANCE (Admin Dashboard)
// ============================================================
app.get('/api/admin/attendance/overview', requireAdminAuth, async (req, res, next) => {
  try {
    const range = String(req.query?.range || 'today').trim();
    const section = String(req.query?.section || '').trim().toLowerCase();
    const classFilter = String(req.query?.class || '').trim();

    const date = todayISO();
    const dateFrom = new Date();
    if (range === 'week') dateFrom.setDate(dateFrom.getDate() - 7);
    else if (range === 'month') dateFrom.setDate(dateFrom.getDate() - 30);
    const dateFromISO = dateFrom.toISOString().slice(0, 10);

    // Total active students
    const { count: totalStudents } = await supabase
      .from('students')
      .select('id', { count: 'exact', head: true })
      .eq('status', 'Active');

    // Attendance rows — no embedded join (avoids missing FK / schema-cache errors)
    let attQuery = supabase
      .from('attendance')
      .select('status, date, student_id');
    if (range === 'today') attQuery = attQuery.eq('date', date);
    else attQuery = attQuery.gte('date', dateFromISO).lte('date', date);

    const { data: attRows, error: attErr } = await attQuery.limit(10000);
    if (attErr) throw attErr;

    // Map student_id → class
    const studentIds = [...new Set((attRows || []).map(r => r.student_id).filter(Boolean))];
    const studentClassById = {};
    if (studentIds.length > 0) {
      // chunk in case of many IDs
      for (let i = 0; i < studentIds.length; i += 500) {
        const chunk = studentIds.slice(i, i + 500);
        const { data: stuRows } = await supabase
          .from('students')
          .select('id, class')
          .in('id', chunk);
        for (const s of stuRows || []) studentClassById[s.id] = s.class;
      }
    }

    // Classes lookup (code → level / id)
    const { data: classRows } = await supabase
      .from('classes')
      .select('id, class_code, class_name, level');
    const classByCode = {};
    for (const c of classRows || []) {
      if (c.class_code) classByCode[c.class_code] = c;
    }

    // Optional section / class filters applied in memory
    let sectionCodes = null;
    if (section && !classFilter) {
      sectionCodes = await classCodesForSection(section);
    }

    const rows = (attRows || []).filter(r => {
      const code = studentClassById[r.student_id];
      if (!code) return true; // keep if unknown; stats still work
      if (classFilter) {
        // allow match by class_code or class id
        const cls = classByCode[code];
        return code === classFilter || cls?.id === classFilter || cls?.class_name === classFilter;
      }
      if (sectionCodes) return sectionCodes.includes(code);
      return true;
    }).map(r => ({
      ...r,
      class_code: studentClassById[r.student_id] || null
    }));

    const present = rows.filter(r => r.status === 'Present' || r.status === 'Late').length;
    const absent = rows.filter(r => r.status === 'Absent').length;
    const recordedStudentIds = new Set(rows.map(r => r.student_id).filter(Boolean));
    const notRecorded = Math.max(0, (totalStudents || 0) - recordedStudentIds.size);

    const stats = {
      total_students: totalStudents || 0,
      present_today: present,
      absent_today: absent,
      not_recorded: notRecorded
    };

    // Section totals (from all active students)
    const { data: studentRows } = await supabase
      .from('students')
      .select('class')
      .eq('status', 'Active');

    const sectionTotals = {
      nursery: { total: 0, present: 0 },
      primary: { total: 0, present: 0 },
      secondary: { total: 0, present: 0 }
    };
    for (const s of studentRows || []) {
      const cls = classByCode[s.class] || null;
      const bucket = cls ? levelToSection(cls.level) : 'other';
      if (sectionTotals[bucket]) sectionTotals[bucket].total += 1;
    }
    for (const r of rows) {
      if (r.status === 'Present' || r.status === 'Late') {
        const cls = classByCode[r.class_code] || null;
        const bucket = cls ? levelToSection(cls.level) : 'other';
        if (sectionTotals[bucket]) sectionTotals[bucket].present += 1;
      }
    }

    // Per-class record status
    const recordsByClass = {};
    for (const c of classRows || []) {
      if (classFilter) {
        if (c.class_code !== classFilter && c.id !== classFilter && c.class_name !== classFilter) continue;
      }
      if (section) {
        const norm = normalizeSection(section);
        if (levelToSection(c.level) !== (norm || '').toLowerCase()) continue;
      }
      recordsByClass[c.class_code] = {
        class_id: c.id,
        class_name: c.class_name || c.class_code,
        status: 'pending'
      };
    }
    for (const r of rows) {
      const code = r.class_code;
      if (code && recordsByClass[code]) recordsByClass[code].status = 'recorded';
    }
    const records = Object.values(recordsByClass).slice(0, 12);

    // Trends Mon–Fri
    const trends = { mon: 0, tue: 0, wed: 0, thu: 0, fri: 0 };
    const dayMap = { 1: 'mon', 2: 'tue', 3: 'wed', 4: 'thu', 5: 'fri' };
    const dayTotals = {};
    for (const r of rows) {
      const d = new Date(r.date + 'T12:00:00');
      const key = dayMap[d.getDay()];
      if (!key) continue;
      if (!dayTotals[key]) dayTotals[key] = { total: 0, present: 0 };
      dayTotals[key].total += 1;
      if (r.status === 'Present' || r.status === 'Late') dayTotals[key].present += 1;
    }
    for (const [k, v] of Object.entries(dayTotals)) {
      trends[k] = v.total > 0 ? Math.round((v.present / v.total) * 1000) / 10 : 0;
    }

    res.json({
      stats,
      sections: {
        nursery: sectionTotals.nursery,
        primary: sectionTotals.primary,
        secondary: sectionTotals.secondary
      },
      records,
      trends
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/attendance/export', requireAdminAuth, async (req, res, next) => {
  try {
    const range = String(req.query?.range || 'today').trim();
    const date = todayISO();
    const dateFrom = new Date();
    if (range === 'week') dateFrom.setDate(dateFrom.getDate() - 7);
    else if (range === 'month') dateFrom.setDate(dateFrom.getDate() - 30);
    const dateFromISO = dateFrom.toISOString().slice(0, 10);

    let query = supabase.from('attendance').select('date, status, student_id, students:student_id ( full_name, admission_no, class )').order('date', { ascending: false });
    if (range === 'today') query = query.eq('date', date);
    else query = query.gte('date', dateFromISO).lte('date', date);

    const { data, error } = await query.limit(5000);
    if (error) throw error;

    const header = ['Date', 'Student', 'Admission No', 'Class', 'Status'];
    const rows = (data || []).map(r => [
      r.date || '', r.students?.full_name || '', r.students?.admission_no || '',
      r.students?.class || '', r.status || ''
    ]);
    const esc = (v) => { const str = String(v ?? ''); return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str; };
    const csv = [header, ...rows].map(r => r.map(esc).join(',')).join('\r\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-attendance.csv"');
    res.status(200).send(csv);
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — RESULTS & PERFORMANCE
// ============================================================
app.get('/api/admin/results/overview', requireAdminAuth, async (req, res, next) => {
  try {
    const section = String(req.query?.section || '').trim().toLowerCase();
    const classFilter = String(req.query?.class || '').trim();
    const band = String(req.query?.band || '').trim().toLowerCase();

    const { count: totalStudents } = await supabase.from('students').select('id', { count: 'exact', head: true }).eq('status', 'Active');

    let query = supabase.from('academic_results')
      .select('student_id, subject_id, total_score, grade, published, students:student_id ( class, full_name )');
    if (classFilter) query = query.eq('students.class', classFilter);
    else if (section) {
      const codes = await classCodesForSection(section);
      if (codes && codes.length > 0) query = query.in('students.class', codes);
    }

    const { data: resultRows, error } = await query.limit(20000);
    if (error) throw error;

    const rows = resultRows || [];
    const assessedStudentIds = new Set(rows.map(r => r.student_id).filter(Boolean));
    const studentsAssessed = assessedStudentIds.size;

    const totalScores = rows.map(r => Number(r.total_score) || 0);
    const avg = totalScores.length > 0 ? totalScores.reduce((a, b) => a + b, 0) / totalScores.length : 0;

    const passing = rows.filter(r => (Number(r.total_score) || 0) >= 50).length;
    const passRate = rows.length > 0 ? (passing / rows.length) * 100 : 0;

    const pendingResults = rows.filter(r => r.published === false).length;

    // Grade distribution
    let excellent = 0, good = 0, average = 0, below = 0;
    for (const r of rows) {
      const s = Number(r.total_score) || 0;
      if (s >= 70) excellent++;
      else if (s >= 60) good++;
      else if (s >= 50) average++;
      else below++;
    }
    const totalGrades = excellent + good + average + below || 1;

    const submissionProgress = rows.length > 0 ? ((rows.length - pendingResults) / rows.length) * 100 : 0;

    // Section averages
    const { data: classRows } = await supabase.from('classes').select('id, class_code, level');
    const classByCode = {};
    for (const c of classRows || []) if (c.class_code) classByCode[c.class_code] = c;

    const sectionScores = { nursery: [], primary: [], secondary: [] };
    for (const r of rows) {
      const cls = classByCode[r.students?.class] || null;
      const bucket = cls ? levelToSection(cls.level) : 'other';
      if (sectionScores[bucket]) sectionScores[bucket].push(Number(r.total_score) || 0);
    }
    const avgOf = (arr) => arr.length > 0 ? arr.reduce((a, b) => a + b, 0) / arr.length : 0;

    // Class performance
    const classScores = {};
    for (const r of rows) {
      const code = r.students?.class;
      if (!code) continue;
      if (!classScores[code]) classScores[code] = [];
      classScores[code].push(Number(r.total_score) || 0);
    }
    let classList = Object.entries(classScores).map(([code, scores]) => ({
      class_id: classByCode[code]?.id || null,
      class_name: classByCode[code]?.class_name || code,
      average: avgOf(scores)
    }));
    if (band) {
      classList = classList.filter(c => {
        if (band === 'excellent') return c.average >= 70;
        if (band === 'good') return c.average >= 60 && c.average < 70;
        if (band === 'review') return c.average < 60;
        return true;
      });
    }
    classList.sort((a, b) => b.average - a.average);

    // Trends by term (current session)
    const { data: sessions } = await supabase.from('sessions').select('id, name, current').eq('current', true).limit(1);
    const currentSession = sessions?.[0]?.name || '2026/2027';
    const termScores = { term1: [], term2: [], term3: [] };
    for (const r of rows) {
      const t = String(r.term || '').toLowerCase();
      if (t.includes('1') || t.includes('first')) termScores.term1.push(Number(r.total_score) || 0);
      else if (t.includes('2') || t.includes('second')) termScores.term2.push(Number(r.total_score) || 0);
      else if (t.includes('3') || t.includes('third')) termScores.term3.push(Number(r.total_score) || 0);
    }

    res.json({
      stats: {
        students_assessed: studentsAssessed,
        total_students: totalStudents || 0,
        school_average: avg,
        pass_rate: passRate,
        pending_results: pendingResults
      },
      grades: {
        excellent, good, average, below_average: below,
        submission_progress: submissionProgress
      },
      sections: {
        nursery: avgOf(sectionScores.nursery),
        primary: avgOf(sectionScores.primary),
        secondary: avgOf(sectionScores.secondary)
      },
      classes: classList.slice(0, 12),
      trends: {
        term1: avgOf(termScores.term1),
        term2: avgOf(termScores.term2),
        term3: avgOf(termScores.term3)
      },
      result_management: {
        first_term: { last_updated: new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) },
        second_term: { last_updated: new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) }
      }
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/results/export', requireAdminAuth, async (req, res, next) => {
  try {
    const section = String(req.query?.section || '').trim().toLowerCase();
    const classFilter = String(req.query?.class || '').trim();

    let query = supabase.from('academic_results')
      .select('session, term, ca_score, exam_score, total_score, grade, published, students:student_id ( full_name, admission_no, class ), subjects:subject_id ( name )')
      .order('session', { ascending: false }).order('term', { ascending: true });
    if (classFilter) query = query.eq('students.class', classFilter);
    else if (section) {
      const codes = await classCodesForSection(section);
      if (codes && codes.length > 0) query = query.in('students.class', codes);
    }

    const { data, error } = await query.limit(5000);
    if (error) throw error;

    const header = ['Session', 'Term', 'Student', 'Admission No', 'Class', 'Subject', 'CA', 'Exam', 'Total', 'Grade', 'Published'];
    const rows = (data || []).map(r => [
      r.session || '', r.term || '', r.students?.full_name || '', r.students?.admission_no || '',
      r.students?.class || '', r.subjects?.name || '', r.ca_score ?? '', r.exam_score ?? '',
      r.total_score ?? '', r.grade || '', r.published ? 'Yes' : 'No'
    ]);
    const esc = (v) => { const str = String(v ?? ''); return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str; };
    const csv = [header, ...rows].map(r => r.map(esc).join(',')).join('\r\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-results.csv"');
    res.status(200).send(csv);
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — TIMETABLE MANAGEMENT
// ============================================================
app.get('/api/admin/timetable/overview', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: classes, error } = await supabase.from('classes').select('id, class_code, class_name, level').order('class_name');
    if (error) throw error;
    const classList = classes || [];
    const totalClasses = classList.length;

    const { data: timetableRows, error: ttErr } = await supabase.from('timetable').select('id, class_id, day_of_week, start_time, end_time, subject');
    if (ttErr) throw ttErr;

    const classIdsWithTimetable = new Set((timetableRows || []).map(r => r.class_id));
    const published = classIdsWithTimetable.size;
    const pending = Math.max(0, totalClasses - published);

    // scheduled lessons this week
    const scheduledLessons = (timetableRows || []).length;

    const { data: sessions } = await supabase.from('sessions').select('name, term, current').eq('current', true).limit(1);
    const currentSession = sessions?.[0]?.name || '2026/2027';
    const currentTerm = sessions?.[0]?.term || '1st Term';

    res.json({
      stats: {
        total_classes: totalClasses,
        published,
        pending,
        scheduled_lessons: scheduledLessons
      },
      session: currentSession,
      term: currentTerm
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/timetable/live', requireAdminAuth, async (req, res, next) => {
  try {
    const now = new Date();
    const dayNames = ['sunday','monday','tuesday','wednesday','thursday','friday','saturday'];
    const todayDay = dayNames[now.getDay()];
    const nowMinutes = now.getHours() * 60 + now.getMinutes();

    // timetable has no staff_id column — do not join or select it
    const { data: rows, error } = await supabase.from('timetable')
      .select('id, class_id, day_of_week, start_time, end_time, subject, room, classes:class_id ( class_name )')
      .ilike('day_of_week', todayDay)
      .order('start_time', { ascending: true });
    if (error) throw error;

    // Optional: map subject → teacher via staff_assignments for today's classes
    const classIds = [...new Set((rows || []).map(r => r.class_id).filter(Boolean))];
    const teacherByClassSubject = {};
    if (classIds.length > 0) {
      const { data: assignments } = await supabase
        .from('staff_assignments')
        .select('class_id, subject, staff:staff_id ( full_name )')
        .in('class_id', classIds);
      for (const a of assignments || []) {
        const key = `${a.class_id}||${String(a.subject || '').toLowerCase()}`;
        if (a.staff?.full_name) teacherByClassSubject[key] = a.staff.full_name;
      }
    }

    const toMinutes = (t) => {
      if (!t) return 0;
      const [h, m] = String(t).split(':').map(Number);
      return (h || 0) * 60 + (m || 0);
    };

    const items = [];
    for (const r of rows || []) {
      const start = toMinutes(r.start_time);
      const end = toMinutes(r.end_time);
      const isOngoing = nowMinutes >= start && nowMinutes < end;
      const isUpcoming = start > nowMinutes;
      const teacherKey = `${r.class_id}||${String(r.subject || '').toLowerCase()}`;
      const teacher = teacherByClassSubject[teacherKey] || '—';

      if (isOngoing) {
        items.push({
          status: 'ongoing',
          class_name: r.classes?.class_name || '—',
          subject: r.subject || '—',
          teacher,
          start_time: r.start_time,
          end_time: r.end_time
        });
      } else if (isUpcoming && items.length < 6) {
        items.push({
          status: 'upcoming',
          class_name: r.classes?.class_name || '—',
          subject: r.subject || '—',
          teacher,
          start_time: r.start_time,
          end_time: r.end_time
        });
      }
    }

    res.json({ items: items.slice(0, 4) });
  } catch (err) { next(err); }
});

app.get('/api/admin/timetable', requireAdminAuth, async (req, res, next) => {
  try {
    const classId = String(req.query?.class_id || '').trim();
    if (!classId) throw badRequest('class_id is required');

    const cls = await resolveClassByIdOrCode(classId);
    if (!cls) throw notFound('Class not found');

    const now = new Date();
    const dayNames = ['sunday','monday','tuesday','wednesday','thursday','friday','saturday'];
    const todayDay = dayNames[now.getDay()];

    const { data: rows, error } = await supabase.from('timetable')
      .select('id, day_of_week, start_time, end_time, subject, room, is_break')
      .eq('class_id', cls.id)
      .ilike('day_of_week', todayDay)
      .order('start_time', { ascending: true });
    if (error) throw error;

    // Resolve teachers from staff_assignments for this class
    const { data: assignments } = await supabase
      .from('staff_assignments')
      .select('subject, staff:staff_id ( full_name )')
      .eq('class_id', cls.id);
    const teacherBySubject = {};
    for (const a of assignments || []) {
      const key = String(a.subject || '').toLowerCase();
      if (key && a.staff?.full_name) teacherBySubject[key] = a.staff.full_name;
    }

    const periods = (rows || []).map(r => ({
      start_time: r.start_time,
      end_time: r.end_time,
      subject: r.subject,
      teacher: teacherBySubject[String(r.subject || '').toLowerCase()] || '—',
      is_break: !!r.is_break
    }));

    res.json({
      class: cls,
      published: periods.length > 0,
      periods
    });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — ANNOUNCEMENTS
// ============================================================
app.get('/api/admin/announcements', requireAdminAuth, async (req, res, next) => {
  try {
    const status = String(req.query?.status || 'all').trim().toLowerCase();
    const audience = String(req.query?.audience || '').trim().toLowerCase();
    const category = String(req.query?.category || '').trim().toLowerCase();
    const q = String(req.query?.q || '').trim();

    // announcements has no created_at — order by published_at (nulls last for drafts)
    const { data: rows, error } = await supabase.from('announcements')
      .select('*')
      .order('published_at', { ascending: false, nullsFirst: false })
      .limit(200);
    if (error) throw error;

    let items = (rows || []).map(r => ({
      id: r.id,
      title: r.title,
      message: r.body || r.message || r.excerpt || '',
      category: r.category || 'general',
      priority: r.priority || 'normal',
      audience: Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : ['parents']),
      sections: Array.isArray(r.sections) ? r.sections : (r.section ? [r.section] : ['all']),
      status: r.status || (r.published_at ? 'published' : (r.scheduled_for ? 'scheduled' : 'draft')),
      published_at: r.published_at || null,
      scheduled_for: r.scheduled_for || null,
      created_at: r.published_at || r.scheduled_for || null
    }));

    if (status && status !== 'all') items = items.filter(i => i.status === status);
    if (audience) items = items.filter(i => i.audience.some(a => String(a).toLowerCase().includes(audience)));
    if (category) items = items.filter(i => String(i.category).toLowerCase() === category);
    if (q) {
      const lower = q.toLowerCase();
      items = items.filter(i => (i.title || '').toLowerCase().includes(lower) || (i.message || '').toLowerCase().includes(lower));
    }

    const allRows = rows || [];
    const total = allRows.length;
    const published = allRows.filter(r => r.published_at).length;
    const scheduled = allRows.filter(r => r.scheduled_for && !r.published_at).length;
    const drafts = allRows.filter(r => !r.published_at && !r.scheduled_for).length;

    const parentsCount = allRows.filter(r => {
      const a = Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : []);
      return a.includes('parents') || a.includes('all') || a.includes('everyone');
    }).length;
    const staffCount = allRows.filter(r => {
      const a = Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : []);
      return a.includes('staff') || a.includes('all') || a.includes('everyone');
    }).length;
    const everyoneCount = allRows.filter(r => {
      const a = Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : []);
      return a.includes('everyone') || a.includes('all');
    }).length;

    const scheduledItems = allRows
      .filter(r => r.scheduled_for && !r.published_at)
      .sort((a, b) => new Date(a.scheduled_for) - new Date(b.scheduled_for))
      .map(r => ({
        title: r.title,
        audience: Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : []),
        sections: Array.isArray(r.sections) ? r.sections : (r.section ? [r.section] : ['all']),
        scheduled_for: r.scheduled_for
      }));

    const recent = allRows
      .filter(r => r.published_at)
      .slice(0, 3)
      .map(r => ({
        title: r.title,
        message: r.body || r.message || r.excerpt || '',
        category: r.category || 'general',
        priority: r.priority || 'normal',
        audience: Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : ['parents']),
        sections: Array.isArray(r.sections) ? r.sections : (r.section ? [r.section] : ['all']),
        status: 'published',
        published_at: r.published_at
      }));

    const { data: sessions } = await supabase.from('sessions').select('name').eq('current', true).limit(1);
    const currentSession = sessions?.[0]?.name || '2026/2027';

    res.json({
      items,
      recent,
      scheduled: scheduledItems,
      stats: { total, published, scheduled, drafts },
      audience: { parents: parentsCount, staff: staffCount, everyone: everyoneCount },
      session: currentSession
    });
  } catch (err) { next(err); }
});

app.post('/api/admin/announcements', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.title) throw badRequest('title is required');
    if (!b.message) throw badRequest('message is required');
    if (!Array.isArray(b.audience) || b.audience.length === 0) throw badRequest('audience must contain at least one value');
    if (!Array.isArray(b.sections) || b.sections.length === 0) throw badRequest('sections must contain at least one value');

    const publication = String(b.publication || 'now').toLowerCase();
    const payload = {
      title: b.title,
      body: b.message,           // or `message` if that’s the real column
      category: b.category || 'general',
      priority: b.priority || 'normal',
      audience: b.audience,
      sections: b.sections,
      published_at: publication === 'now' ? new Date().toISOString() : null,
      scheduled_for: publication === 'schedule' ? b.scheduled_for : null
    };

    const { data, error } = await supabase.from('announcements').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({ ok: true, message: 'Announcement created', announcement: data });
  } catch (err) { next(err); }
});

app.patch('/api/admin/announcements/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.title !== undefined) updates.title = b.title;
    if (b.message !== undefined) updates.body = b.message;
    if (b.category !== undefined) updates.category = b.category;
    if (b.priority !== undefined) updates.priority = b.priority;
    if (b.audience !== undefined) updates.audience = b.audience;
    if (b.sections !== undefined) updates.sections = b.sections;
    if (b.status !== undefined) {
      updates.status = b.status;
      if (b.status === 'published') updates.published_at = new Date().toISOString();
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('announcements').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Announcement updated', announcement: data });
  } catch (err) { next(err); }
});

app.delete('/api/admin/announcements/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { error } = await supabase.from('announcements').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true, message: 'Announcement deleted' });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — SCHOOL CALENDAR
// ============================================================
app.get('/api/admin/calendar', requireAdminAuth, async (req, res, next) => {
  try {
    const status = String(req.query?.status || 'all').trim().toLowerCase();
    const category = String(req.query?.category || '').trim().toLowerCase();
    const audience = String(req.query?.audience || '').trim().toLowerCase();

    const { data: rows, error } = await supabase.from('school_events')
      .select('*').order('event_date', { ascending: true }).limit(500);
    if (error) throw error;

    const allRows = rows || [];
    const now = new Date();

    let events = allRows.map(r => ({
      id: r.id,
      title: r.title,
      description: r.description || '',
      category: r.category || 'event',
      start_date: r.event_date || r.start_date || r.date || null,
      end_date: r.end_date || r.event_date || null,
      location: r.location || '',
      audience: Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : ['everyone']),
      sections: Array.isArray(r.sections) ? r.sections : (r.section ? [r.section] : ['all']),
      status: r.status || (r.published_at ? 'published' : 'draft')
    }));

    if (status && status !== 'all') events = events.filter(e => e.status === status);
    if (category) events = events.filter(e => String(e.category).toLowerCase() === category);
    if (audience) events = events.filter(e => e.audience.some(a => String(a).toLowerCase().includes(audience)));

    // Stats
    const total = allRows.length;
    const upcoming = allRows.filter(r => {
      const d = r.event_date || r.start_date || r.date;
      return d && new Date(d) >= now;
    }).length;
    const completed = allRows.filter(r => {
      const d = r.event_date || r.start_date || r.date;
      return d && new Date(d) < now;
    }).length;
    const holidays = allRows.filter(r => String(r.category || '').toLowerCase() === 'holiday').length;

    // Categories
    const categories = {
      academic: allRows.filter(r => String(r.category || '').toLowerCase() === 'academic').length,
      event: allRows.filter(r => String(r.category || '').toLowerCase() === 'event').length,
      holiday: holidays,
      exam: allRows.filter(r => String(r.category || '').toLowerCase() === 'exam' || String(r.category || '').toLowerCase() === 'examination').length,
      meeting: allRows.filter(r => String(r.category || '').toLowerCase() === 'meeting').length,
      deadline: allRows.filter(r => String(r.category || '').toLowerCase() === 'deadline').length
    };

    // Upcoming events list
    const upcomingItems = allRows
      .filter(r => {
        const d = r.event_date || r.start_date || r.date;
        return d && new Date(d) >= now;
      })
      .sort((a, b) => new Date(a.event_date || a.start_date || a.date) - new Date(b.event_date || b.start_date || b.date))
      .slice(0, 6)
      .map(r => ({
        title: r.title,
        category: r.category || 'event',
        start_date: r.event_date || r.start_date || r.date
      }));

    // Terms
    const { data: sessions } = await supabase.from('sessions').select('name, term, current').eq('current', true).limit(1);
    const currentSession = sessions?.[0]?.name || '2026/2027';

    const terms = [];
    try {
      const { data: termRows } = await supabase.from('terms').select('name, start_date, end_date, status').order('start_date');
      if (termRows && termRows.length > 0) {
        for (const t of termRows) {
          terms.push({
            name: t.name,
            start_date: t.start_date,
            end_date: t.end_date,
            status: t.status || (new Date(t.end_date) < now ? 'completed' : new Date(t.start_date) > now ? 'upcoming' : 'upcoming')
          });
        }
      }
    } catch (_) {}

    res.json({
      events,
      upcoming: upcomingItems,
      terms,
      stats: { total, upcoming, completed, holidays },
      categories,
      session: currentSession
    });
  } catch (err) { next(err); }
});

app.post('/api/admin/calendar', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.title) throw badRequest('title is required');
    if (!b.start_date) throw badRequest('start_date is required');
    if (!Array.isArray(b.audience) || b.audience.length === 0) throw badRequest('audience must contain at least one value');
    if (!Array.isArray(b.sections) || b.sections.length === 0) throw badRequest('sections must contain at least one value');

    const payload = {
      title: b.title,
      description: b.description || '',
      category: b.category || 'event',
      event_date: b.start_date,
      start_date: b.start_date,
      end_date: b.end_date || b.start_date,
      location: b.location || '',
      audience: b.audience,
      sections: b.sections,
      status: b.status || 'published',
      published_at: (b.status || 'published') === 'published' ? new Date().toISOString() : null,
      created_by: req.staff?.full_name || 'Admin'
    };

    const { data, error } = await supabase.from('school_events').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({ ok: true, message: 'Event created', event: data });
  } catch (err) { next(err); }
});

app.patch('/api/admin/calendar/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.title !== undefined) updates.title = b.title;
    if (b.description !== undefined) updates.description = b.description;
    if (b.category !== undefined) updates.category = b.category;
    if (b.start_date !== undefined) { updates.event_date = b.start_date; updates.start_date = b.start_date; }
    if (b.end_date !== undefined) updates.end_date = b.end_date;
    if (b.location !== undefined) updates.location = b.location;
    if (b.audience !== undefined) updates.audience = b.audience;
    if (b.sections !== undefined) updates.sections = b.sections;
    if (b.status !== undefined) {
      updates.status = b.status;
      if (b.status === 'published') updates.published_at = new Date().toISOString();
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('school_events').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Event updated', event: data });
  } catch (err) { next(err); }
});

app.delete('/api/admin/calendar/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { error } = await supabase.from('school_events').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true, message: 'Event deleted' });
  } catch (err) { next(err); }
});

app.get('/api/admin/calendar/export', requireAdminAuth, async (req, res, next) => {
  try {
    const status = String(req.query?.status || 'all').trim().toLowerCase();
    const category = String(req.query?.category || '').trim().toLowerCase();
    const audience = String(req.query?.audience || '').trim().toLowerCase();

    let query = supabase.from('school_events').select('*').order('event_date', { ascending: true });
    const { data, error } = await query.limit(5000);
    if (error) throw error;

    let rows = data || [];
    if (status && status !== 'all') rows = rows.filter(r => (r.status || 'published') === status);
    if (category) rows = rows.filter(r => String(r.category || '').toLowerCase() === category);
    if (audience) rows = rows.filter(r => {
      const a = Array.isArray(r.audience) ? r.audience : (r.audience ? [r.audience] : []);
      return a.some(x => String(x).toLowerCase().includes(audience));
    });

    const header = ['Title', 'Category', 'Start Date', 'End Date', 'Location', 'Audience', 'Status'];
    const csvRows = rows.map(r => {
      const aud = Array.isArray(r.audience) ? r.audience.join('; ') : (r.audience || '');
      return [
        r.title || '', r.category || 'event',
        r.event_date || r.start_date || '', r.end_date || '',
        r.location || '', aud, r.status || 'published'
      ];
    });
    const esc = (v) => { const str = String(v ?? ''); return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str; };
    const csv = [header, ...csvRows].map(r => r.map(esc).join(',')).join('\r\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-calendar.csv"');
    res.status(200).send(csv);
  } catch (err) { next(err); }
});

// ============================================================
// BURSARY — DASHBOARD, FEES, ACCOUNTS, RECORDS
// ============================================================
// All routes below require the Bursar role (requireBursaryAuth).
// They read/write the same tables the Admin API uses:
//   students, classes, parents, staff, payments, invoices,
//   receipts, fee_categories, sessions, school_events, ...
// If a table doesn't exist yet, the route returns a clean error
// instead of crashing the server.

const BURSARY_RECEIPT_BUCKET   = process.env.BURSARY_RECEIPT_BUCKET   || 'receipts';
const BURSARY_INVOICE_BUCKET   = process.env.BURSARY_INVOICE_BUCKET   || 'invoices';
const BURSARY_STATEMENT_BUCKET = process.env.BURSARY_STATEMENT_BUCKET || 'statements';

// ── small local helpers ──────────────────────────────────────
function bursarNaira(n) { return Number(n || 0); }
function bursarIso(d) { return d ? String(d).slice(0, 10) : null; }

async function bursarCurrentSession() {
  // Reuse resolveSession from the file; fall back to first row if missing.
  try {
    const s = await resolveSession(null);
    return s ? { id: s.id, name: s.name, term: s.term || '1st Term' } : { id: null, name: '2026/2027', term: '1st Term' };
  } catch (_) {
    return { id: null, name: '2026/2027', term: '1st Term' };
  }
}

async function bursarStudentById(id) {
  const { data, error } = await supabase
    .from('students')
    .select('id, full_name, admission_no, class, level, parent_id, photo_url, status')
    .eq('id', id)
    .maybeSingle();
  if (error) throw error;
  return data || null;
}

// Compute totals for one student from the payments table.
// Only payments with status 'successful' count as collected.
async function bursarStudentTotals(studentId, sessionName) {
  const { data: rows, error } = await supabase
    .from('payments')
    .select('amount, status, session')
    .eq('student_id', studentId);
  if (error) throw error;

  const scoped = (rows || []).filter(r => !sessionName || !r.session || r.session === sessionName);
  const paid = scoped
    .filter(r => String(r.status || '').toLowerCase() === 'successful')
    .reduce((s, r) => s + Number(r.amount || 0), 0);
  return { paid };
}

async function bursarStudentFees(studentId, sessionName) {
  // Sum of invoices (status issued/pending) for this student/session
  const { data: rows, error } = await supabase
    .from('invoices')
    .select('amount, status, session')
    .eq('student_id', studentId);
  if (error) throw error;

  const scoped = (rows || []).filter(r => !sessionName || !r.session || r.session === sessionName);
  const total = scoped
    .filter(r => ['issued', 'pending', 'paid', 'overdue'].includes(String(r.status || '').toLowerCase()) || !r.status)
    .reduce((s, r) => s + Number(r.amount || 0), 0);
  return { total, rows: scoped };
}

// ============================================================
// BURSARY — DASHBOARD
// ============================================================
app.get('/api/bursar/dashboard', requireBursaryAuth, async (req, res, next) => {
  try {
    const session = await bursarCurrentSession();

    // Payments
    const { data: payments, error: pErr } = await supabase
      .from('payments')
      .select('id, amount, status, student_id, category_name, class_name, created_at, student_name')
      .order('created_at', { ascending: false })
      .limit(2000);
    if (pErr) throw pErr;

    const allPayments = payments || [];
    const successful = allPayments.filter(p => String(p.status || '').toLowerCase() === 'successful');
    const pending   = allPayments.filter(p => String(p.status || '').toLowerCase() === 'pending');
    const totalCollected = successful.reduce((s, p) => s + Number(p.amount || 0), 0);

    // Students
    const { count: totalStudents } = await supabase
      .from('students').select('id', { count: 'exact', head: true });
    const { count: totalStaff } = await supabase
      .from('staff').select('id', { count: 'exact', head: true });

    // Fee collection by section — sum invoices per section
    const { data: invoices } = await supabase
      .from('invoices')
      .select('amount, status, section, class_name');
    const { data: classRows } = await supabase
      .from('classes').select('class_code, class_name, level');
    const classByName = {};
    for (const c of classRows || []) if (c.class_name) classByName[c.class_name] = c;

    const sectionTotals = { Nursery: { assigned: 0, collected: 0 }, Primary: { assigned: 0, collected: 0 }, Secondary: { assigned: 0, collected: 0 } };
    for (const inv of invoices || []) {
      const cls = classByName[inv.class_name] || null;
      const sec = inv.section || (cls ? levelToSection(cls.level) : 'other');
      const bucket = sec === 'nursery' ? 'Nursery' : sec === 'primary' ? 'Primary' : sec === 'secondary' ? 'Secondary' : null;
      if (!bucket) continue;
      sectionTotals[bucket].assigned += Number(inv.amount || 0);
    }
    for (const p of successful) {
      const cls = classByName[p.class_name] || null;
      const sec = cls ? levelToSection(cls.level) : 'other';
      const bucket = sec === 'nursery' ? 'Nursery' : sec === 'primary' ? 'Primary' : sec === 'secondary' ? 'Secondary' : null;
      if (bucket) sectionTotals[bucket].collected += Number(p.amount || 0);
    }
    const feeCollection = Object.entries(sectionTotals).map(([name, v]) => ({
      name,
      collected_amount: v.collected,
      collected_percent: v.assigned > 0 ? Math.round((v.collected / v.assigned) * 100) : 0
    }));

    // Outstanding overview — students with any invoice whose paid < amount
    // We compute per student from payments + invoices (bounded to 2000 students)
    const { data: studentRows } = await supabase
      .from('students').select('id, full_name, class').limit(2000);
    const { data: allInvoiceRows } = await supabase
      .from('invoices').select('student_id, amount, status');
    const { data: allPaymentRows } = await supabase
      .from('payments').select('student_id, amount, status');

    const invByStudent = {}, payByStudent = {};
    for (const inv of allInvoiceRows || []) {
      invByStudent[inv.student_id] = (invByStudent[inv.student_id] || 0) + Number(inv.amount || 0);
    }
    for (const p of allPaymentRows || []) {
      if (String(p.status || '').toLowerCase() === 'successful') {
        payByStudent[p.student_id] = (payByStudent[p.student_id] || 0) + Number(p.amount || 0);
      }
    }
    let outstandingTotal = 0, partial = 0, unpaid = 0;
    for (const s of studentRows || []) {
      const inv = invByStudent[s.id] || 0;
      const paid = payByStudent[s.id] || 0;
      if (inv > paid) {
        outstandingTotal++;
        if (paid > 0) partial++; else unpaid++;
      }
    }

    res.json({
      session: session.name,
      term: session.term,
      summary: {
        total_collected: totalCollected,
        outstanding_fees: Object.values(sectionTotals).reduce((s, v) => s + (v.assigned - v.collected), 0),
        payments_received: successful.length,
        collection_rate: (totalCollected + Object.values(sectionTotals).reduce((s, v) => s + (v.assigned - v.collected), 0)) > 0
          ? Math.round((totalCollected / (totalCollected + Object.values(sectionTotals).reduce((s, v) => s + (v.assigned - v.collected), 0))) * 1000) / 10
          : 0
      },
      fee_collection: feeCollection,
      recent_transactions: successful.slice(0, 6).map(p => ({
        id: p.id,
        student_name: p.student_name || 'Unknown',
        payment_type: p.category_name || 'Payment',
        class_name: p.class_name || '—',
        amount: Number(p.amount || 0),
        status: p.status || 'successful'
      })),
      outstanding: { total: outstandingTotal, partially_paid: partial, unpaid }
    });
  } catch (err) { next(err); }
});

// ============================================================
// BURSARY — FEES & PAYMENTS  (current academic session only)
// ============================================================
app.get('/api/bursar/fees-payments', requireBursaryAuth, async (req, res, next) => {
  try {
    const dateFilter = String(req.query?.date_filter || 'session').toLowerCase();
    const dateFrom = String(req.query?.date_from || '').trim();
    const dateTo = String(req.query?.date_to || '').trim();
    const term = String(req.query?.term || '').trim();
    const section = String(req.query?.section || '').trim().toLowerCase();
    const status = String(req.query?.status || '').trim().toLowerCase();
    const q = String(req.query?.q || '').trim().toLowerCase();
    const page = Math.max(1, parseInt(req.query?.page || '1', 10) || 1);
    const pageSize = Math.min(200, Math.max(1, parseInt(req.query?.page_size || '20', 10) || 20));

    // ── Active session (this page is always scoped to it) ──
    const session = await bursarCurrentSession();
    const sessionName = session.name || '2026/2027';
    const currentTerm = session.term || '1st Term';

    // ── Date window within the session ──
    const now = new Date();
    const todayISO = now.toISOString().slice(0, 10);
    let fromDate = null;
    let toDate = null;

    if (dateFilter === 'today') {
      fromDate = todayISO;
      toDate = todayISO;
    } else if (dateFilter === 'yesterday') {
      const d = new Date(now);
      d.setDate(d.getDate() - 1);
      fromDate = toDate = d.toISOString().slice(0, 10);
    } else if (dateFilter === 'week') {
      const d = new Date(now);
      d.setDate(d.getDate() - 7);
      fromDate = d.toISOString().slice(0, 10);
    } else if (dateFilter === 'month') {
      const d = new Date(now.getFullYear(), now.getMonth(), 1);
      fromDate = d.toISOString().slice(0, 10);
    } else if (dateFilter === 'custom') {
      if (dateFrom) fromDate = dateFrom;
      if (dateTo) toDate = dateTo;
    }
    // dateFilter === 'session' → no date bounds

    // ── Payments for CURRENT SESSION only ──
    let query = supabase
      .from('payments')
      .select(
        'id, reference, student_id, student_name, category_name, class_name, amount, status, method, session, term, note, rejection_reason, created_at, verified_at',
        { count: 'exact' }
      )
      .eq('session', sessionName) // primary scope = session, not term
      .order('created_at', { ascending: false });

    if (term) query = query.eq('term', term);
    if (status) query = query.eq('status', status);
    if (fromDate) query = query.gte('created_at', `${fromDate}T00:00:00`);
    if (toDate) query = query.lte('created_at', `${toDate}T23:59:59`);

    // Pull enough rows to apply section/search, then paginate in memory
    const { data: rows, error } = await query.limit(3000);
    if (error) throw error;

    const sectionOf = (className) => {
      const c = String(className || '').toLowerCase();
      if (c.includes('nur') || c.includes('pre')) return 'nursery';
      if (c.includes('pri') || c.includes('basic') || c.includes('pry')) return 'primary';
      if (c.includes('jss') || c.includes('ss') || c.includes('sec')) return 'secondary';
      return 'other';
    };

    let items = rows || [];

    if (section) {
      items = items.filter((p) => sectionOf(p.class_name) === section);
    }
    if (q) {
      items = items.filter((p) => {
        const hay = `${p.student_name || ''} ${p.reference || ''} ${p.class_name || ''} ${p.category_name || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    const total = items.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const start = (page - 1) * pageSize;
    const pageItems = items.slice(start, start + pageSize);

    const transactions = pageItems.map((p) => ({
      id: p.id,
      reference: p.reference || p.id,
      student_name: p.student_name || 'Unknown',
      class_name: p.class_name || '—',
      category_name: p.category_name || 'School Fees',
      amount: Number(p.amount) || 0,
      method: p.method || '—',
      status: String(p.status || 'pending').toLowerCase(),
      session: p.session || sessionName,
      term: p.term || null,
      note: p.note || null,
      rejection_reason: p.rejection_reason || null,
      created_at: p.created_at,
      paid_at: p.verified_at || p.created_at
    }));

    // ── Summary cards: entire current session (ignore page filters except session) ──
    const { data: allSessionPays } = await supabase
      .from('payments')
      .select('amount, status')
      .eq('session', sessionName);

    const all = allSessionPays || [];
    const successful = all.filter((p) => String(p.status || '').toLowerCase() === 'successful');
    const pending = all.filter((p) => String(p.status || '').toLowerCase() === 'pending');
    const totalCollected = successful.reduce((s, p) => s + (Number(p.amount) || 0), 0);

    // Outstanding from fee_accounts for this session (fallback: invoices)
    let outstandingFees = 0;
    try {
      const { data: accounts } = await supabase
        .from('fee_accounts')
        .select('total_fee, amount_paid')
        .eq('session', sessionName);
      const totalFees = (accounts || []).reduce((s, a) => s + Number(a.total_fee || 0), 0);
      const totalPaid = (accounts || []).reduce((s, a) => s + Number(a.amount_paid || 0), 0);
      outstandingFees = Math.max(0, totalFees - totalPaid);
    } catch (_) {
      try {
        const { data: invRows } = await supabase
          .from('invoices')
          .select('amount')
          .eq('session', sessionName);
        const assigned = (invRows || []).reduce((s, r) => s + Number(r.amount || 0), 0);
        outstandingFees = Math.max(0, assigned - totalCollected);
      } catch (__) {
        outstandingFees = 0;
      }
    }

    res.json({
      session: sessionName,
      term: currentTerm,
      summary: {
        total_collected: totalCollected,
        outstanding_fees: outstandingFees,
        successful_payments: successful.length,
        pending_verification: pending.length
      },
      transactions,
      total,
      total_pages: totalPages,
      page,
      page_size: pageSize
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/fees-payments/export', requireBursaryAuth, async (req, res, next) => {
  try {
    const status = String(req.query?.status || '').trim().toLowerCase();
    const term = String(req.query?.term || '').trim();
    const q = String(req.query?.q || '').trim().toLowerCase();

    // Always current session — ignore any client-supplied session
    const session = await bursarCurrentSession();
    const sessionName = session.name || '2026/2027';

    let query = supabase
      .from('payments')
      .select('reference, student_name, category_name, class_name, amount, status, method, session, term, created_at')
      .eq('session', sessionName)
      .order('created_at', { ascending: false })
      .limit(5000);

    if (status) query = query.eq('status', status);
    if (term) query = query.eq('term', term);

    const { data, error } = await query;
    if (error) throw error;

    let rows = data || [];
    if (q) {
      rows = rows.filter(
        (p) =>
          String(p.reference || '').toLowerCase().includes(q) ||
          String(p.student_name || '').toLowerCase().includes(q) ||
          String(p.class_name || '').toLowerCase().includes(q)
      );
    }

    const header = ['Reference', 'Student', 'Category', 'Class', 'Amount', 'Status', 'Method', 'Session', 'Term', 'Date'];
    const esc = (v) => {
      const s = String(v ?? '');
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const csv = [header, ...rows.map((r) => [
      r.reference || '',
      r.student_name || '',
      r.category_name || '',
      r.class_name || '',
      Number(r.amount || 0),
      r.status || '',
      r.method || '',
      r.session || sessionName,
      r.term || '',
      r.created_at ? String(r.created_at).slice(0, 10) : ''
    ])]
      .map((r) => r.map(esc).join(','))
      .join('\r\n');

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="saint-academy-transactions.csv"');
    res.status(200).send(csv);
  } catch (err) {
    next(err);
  }
});

// Record a payment (starts as pending — not counted as collected until verified)
app.post('/api/bursar/payments', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const student_id = b.student_id;
    const fee_category_id = b.fee_category_id;
    const amount = Number(b.amount || 0);
    const method = String(b.method || 'Cash').trim();
    const reference = b.reference ? String(b.reference).trim() : null;
    const note = b.note ? String(b.note).trim() : null;
    const term = b.term ? String(b.term).trim() : null;

    if (!student_id) throw badRequest('student_id is required');
    if (!fee_category_id) throw badRequest('fee_category_id is required');
    if (!amount || amount <= 0) throw badRequest('amount must be greater than 0');

    if (reference) {
      const { data: dup } = await supabase
        .from('payments')
        .select('id')
        .ilike('reference', reference)
        .maybeSingle();
      if (dup) throw badRequest('Duplicate transaction reference');
    }

    const student = await bursarStudentById(student_id);
    if (!student) throw notFound('Student not found');

    let class_name = student.class || null;
    if (student.class) {
      const { data: cls } = await supabase
        .from('classes')
        .select('class_name')
        .eq('class_code', student.class)
        .maybeSingle();
      if (cls?.class_name) class_name = cls.class_name;
    }

    let category_name = null;
    {
      const { data: cat } = await supabase
        .from('fee_categories')
        .select('name')
        .eq('id', fee_category_id)
        .maybeSingle();
      if (cat?.name) category_name = cat.name;
    }

    // Always stamp the ACTIVE session — never trust client session
    const session = await bursarCurrentSession();

    const payload = {
      student_id,
      student_name: student.full_name || null,
      class_name,
      fee_category_id,
      category_name,
      amount,
      method,
      reference: reference || `SA-TXN-${Date.now()}`,
      note,
      status: 'pending',
      session: session.name,           // session-based
      term: term || session.term || null,
      recorded_by: req.staff?.full_name || 'Bursar',
      created_at: new Date().toISOString()
    };

    const { data, error } = await supabase.from('payments').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({ ok: true, message: 'Payment recorded', payment: data });
  } catch (err) {
    next(err);
  }
});

// List payments (for receipt modal, filters, etc.)
app.get('/api/bursar/payments', requireBursaryAuth, async (req, res, next) => {
  try {
    const status = String(req.query?.status || '').trim().toLowerCase();
    const sessionQ = String(req.query?.session || '').trim();
    const q = String(req.query?.q || '').trim().toLowerCase();
    const page = Math.max(1, parseInt(req.query?.page || '1', 10) || 1);
    const pageSize = Math.min(500, Math.max(1, parseInt(req.query?.page_size || '50', 10) || 50));

    const session = await bursarCurrentSession();
    const sessionName = sessionQ || session.name || '2026/2027';

    let query = supabase
      .from('payments')
      .select('*')
      .eq('session', sessionName)
      .order('created_at', { ascending: false })
      .limit(2000);

    if (status) query = query.eq('status', status);

    const { data, error } = await query;
    if (error) throw error;

    let items = (data || []).map(shapePayment);
    if (q) {
      items = items.filter((p) => {
        const hay = `${p.student_name || ''} ${p.reference || ''} ${p.class_name || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    const total = items.length;
    const start = (page - 1) * pageSize;
    const pageItems = items.slice(start, start + pageSize);

    res.json({
      items: pageItems,
      payments: pageItems,
      total,
      page,
      page_size: pageSize
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/payments/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase
      .from('payments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (error) throw error;
    if (!data) throw notFound('Payment not found');
    res.json(data);
  } catch (err) {
    next(err);
  }
});

app.post('/api/bursar/payments/:id/verify', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: row } = await supabase
      .from('payments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!row) throw notFound('Payment not found');
    if (String(row.status || '').toLowerCase() === 'successful') {
      throw badRequest('Payment already verified');
    }

    const { data, error } = await supabase
      .from('payments')
      .update({
        status: 'successful',
        verified_by: req.staff?.full_name || 'Bursar',
        verified_at: new Date().toISOString()
      })
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;

    // Keep fee_accounts in sync when possible
    try {
      if (data.student_id && data.session) {
        let accQ = supabase
          .from('fee_accounts')
          .select('id, amount_paid')
          .eq('student_id', data.student_id)
          .eq('session', data.session);
        if (data.term) accQ = accQ.eq('term', data.term);
        const { data: acc } = await accQ.maybeSingle();
        if (acc?.id) {
          await supabase
            .from('fee_accounts')
            .update({ amount_paid: (Number(acc.amount_paid) || 0) + (Number(data.amount) || 0) })
            .eq('id', acc.id);
        }
      }
    } catch (e) {
      console.warn('[bursar] fee_accounts sync on verify:', e.message);
    }

    res.json({ ok: true, message: 'Payment verified', payment: data });
  } catch (err) {
    next(err);
  }
});

app.post('/api/bursar/payments/:id/reject', requireBursaryAuth, async (req, res, next) => {
  try {
    const reason = String(req.body?.reason || '').trim();
    if (!reason) throw badRequest('Rejection reason is required');

    const { data: row } = await supabase
      .from('payments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!row) throw notFound('Payment not found');
    if (String(row.status || '').toLowerCase() === 'successful') {
      throw badRequest('Verified payments cannot be rejected');
    }

    const { data, error } = await supabase
      .from('payments')
      .update({
        status: 'rejected',
        rejection_reason: reason,
        rejected_by: req.staff?.full_name || 'Bursar',
        rejected_at: new Date().toISOString()
      })
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;

    res.json({ ok: true, message: 'Payment rejected', payment: data });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/payments/:id/receipt', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: row } = await supabase
      .from('payments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!row) throw notFound('Payment not found');
    if (String(row.status || '').toLowerCase() !== 'successful') {
      throw badRequest('Receipts can only be issued for verified payments');
    }

    let url = row.receipt_url || null;
    if (!url) {
      const { data: rec } = await supabase
        .from('receipts')
        .select('*')
        .eq('payment_id', row.id)
        .maybeSingle();
      if (rec?.url) url = rec.url;
    }
    if (!url) throw notFound('Receipt not generated yet');
    res.json({ receipt_url: url, url });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// BURSARY — STUDENTS' ACCOUNTS
// ============================================================
app.get('/api/bursar/student-accounts', requireBursaryAuth, async (req, res, next) => {
  try {
    const session = await bursarCurrentSession();
    const statusFilter = String(req.query?.status || '').trim().toLowerCase();
    const sectionFilter = String(req.query?.section || '').trim().toLowerCase();
    const classFilter = String(req.query?.class_id || '').trim();
    const q = String(req.query?.q || '').trim().toLowerCase();

    const { data: students, error } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class, level, status')
      .order('full_name').limit(2000);
    if (error) throw error;

    const { data: classRows } = await supabase.from('classes').select('id, class_code, class_name, level');
    const classByCode = {};
    for (const c of classRows || []) if (c.class_code) classByCode[c.class_code] = c;

    const { data: invRows } = await supabase.from('invoices').select('student_id, amount');
    const { data: payRows } = await supabase.from('payments').select('student_id, amount, status');
    const invBy = {}, payBy = {};
    for (const i of invRows || []) invBy[i.student_id] = (invBy[i.student_id] || 0) + Number(i.amount || 0);
    for (const p of payRows || []) {
      if (String(p.status || '').toLowerCase() === 'successful') {
        payBy[p.student_id] = (payBy[p.student_id] || 0) + Number(p.amount || 0);
      }
    }

    let list = (students || []).map(s => {
      const cls = classByCode[s.class] || null;
      const total = invBy[s.id] || 0;
      const paid = payBy[s.id] || 0;
      const balance = Math.max(0, total - paid);
      const status = balance <= 0 ? 'paid' : (paid > 0 ? 'partial' : 'unpaid');
      return {
        id: s.id,
        full_name: s.full_name,
        admission_number: s.admission_no || '',
        class_name: cls?.class_name || s.class || '—',
        section_name: cls ? levelToSection(cls.level) : (s.level || ''),
        total_fees: total,
        total_paid: paid,
        balance,
        _status: status
      };
    });

    if (q) list = list.filter(x =>
      String(x.full_name || '').toLowerCase().includes(q) ||
      String(x.admission_number || '').toLowerCase().includes(q));
    if (statusFilter) list = list.filter(x => x._status === statusFilter);
    if (sectionFilter) list = list.filter(x => String(x.section_name || '').toLowerCase() === sectionFilter);
    if (classFilter) {
      const cls = classByCode[classFilter] || (classRows || []).find(c => c.id === classFilter);
      if (cls) list = list.filter(x => x.class_name === cls.class_name);
    }

    const summary = {
      total: list.length,
      fully_paid: list.filter(x => x._status === 'paid').length,
      partially_paid: list.filter(x => x._status === 'partial').length,
      unpaid: list.filter(x => x._status === 'unpaid').length
    };

    const filters = {
      sections: [...new Set((classRows || []).map(c => levelToSection(c.level)).filter(Boolean))].map(id => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) })),
      classes: (classRows || []).map(c => ({ id: c.id, code: c.class_code, name: c.class_name }))
    };

    res.json({
      session: session.name,
      term: session.term,
      summary,
      filters,
      accounts: list.map(({ _status, ...rest }) => rest)
    });
  } catch (err) { next(err); }
});

app.get('/api/bursar/student-accounts/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const session = await bursarCurrentSession();
    const student = await bursarStudentById(req.params.id);
    if (!student) throw notFound('Student not found');

    let class_name = student.class || null, section_name = student.level || '';
    if (student.class) {
      const { data: cls } = await supabase.from('classes').select('class_name, level').eq('class_code', student.class).maybeSingle();
      if (cls) { class_name = cls.class_name || class_name; section_name = levelToSection(cls.level); }
    }

    let parent = null;
    if (student.parent_id) {
      const { data: p } = await supabase.from('parents')
        .select('id, full_name, primary_phone, email, relationship').eq('id', student.parent_id).maybeSingle();
      if (p) parent = p;
    }

    const invBy = await bursarStudentFees(student.id, session.name);
    const payTotals = await bursarStudentTotals(student.id, session.name);
    const total = invBy.total;
    const paid = payTotals.paid;
    const balance = Math.max(0, total - paid);

    // Payment history
    const { data: history } = await supabase.from('payments')
      .select('id, reference, amount, method, category_name, status, created_at')
      .eq('student_id', student.id).order('created_at', { ascending: false }).limit(100);

    // Documents (invoices + receipts)
    const docs = [];
    for (const inv of invBy.rows || []) {
      docs.push({
        id: inv.id || `inv-${docs.length}`,
        type: 'invoice',
        title: `Invoice ${inv.reference || inv.id || ''}`.trim(),
        subtitle: inv.created_at ? String(inv.created_at).slice(0, 10) : (inv.session || ''),
        url: inv.url || null
      });
    }
    const { data: receipts } = await supabase.from('receipts')
      .select('id, url, created_at, reference').eq('student_id', student.id).limit(50);
    for (const r of receipts || []) {
      docs.push({
        id: r.id, type: 'receipt',
        title: `Receipt ${r.reference || r.id}`,
        subtitle: r.created_at ? String(r.created_at).slice(0, 10) : '',
        url: r.url || null
      });
    }

    res.json({
      student: {
        id: student.id,
        full_name: student.full_name,
        admission_number: student.admission_no || '',
        class_name: class_name || '—',
        section_name: section_name || '—',
        photo_url: student.photo_url ? await toSignedUrl(student.photo_url, 'student-photos') : null,
        parent_name: parent?.full_name || '—',
        parent_phone: parent?.primary_phone || '—',
        parent_email: parent?.email || '',
        total_fees: total,
        total_paid: paid,
        balance
      },
      fee_breakdown: (invBy.rows || []).map(r => ({
        name: r.category_name || r.description || 'Fee',
        amount: Number(r.amount || 0)
      })),
      payment_history: (history || []).map(p => ({
        id: p.id,
        reference: p.reference || p.id,
        amount: Number(p.amount || 0),
        method: p.method || '—',
        category_name: p.category_name || 'Payment',
        status: p.status || 'pending',
        created_at: p.created_at
      })),
      documents: docs
    });
  } catch (err) { next(err); }
});

app.post('/api/bursar/students/:id/invoice', requireBursaryAuth, async (req, res, next) => {
  try {
    const student = await bursarStudentById(req.params.id);
    if (!student) throw notFound('Student not found');

    const session = await bursarCurrentSession();
    const amount = Number(req.body?.amount || 0);

    const payload = {
      student_id: student.id,
      student_name: student.full_name,
      class_name: student.class || null,
      session: req.body?.session || session.name,
      term: req.body?.term || session.term,
      fee_category_id: req.body?.fee_category_id || null,
      amount,
      due_date: req.body?.due_date || null,
      note: req.body?.note || null,
      status: 'issued',
      reference: `SA-INV-${Date.now()}`,
      created_by: req.staff?.full_name || 'Bursar',
      created_at: new Date().toISOString()
    };

    const { data, error } = await supabase.from('invoices').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({ ok: true, invoice: data, invoice_url: data.url || null });
  } catch (err) { next(err); }
});

app.get('/api/bursar/students/:id/statement', requireBursaryAuth, async (req, res, next) => {
  try {
    const student = await bursarStudentById(req.params.id);
    if (!student) throw notFound('Student not found');

    const session = await bursarCurrentSession();
    const invTotals = await bursarStudentFees(student.id, session.name);
    const payTotals = await bursarStudentTotals(student.id, session.name);

    // Build a simple CSV statement on the fly and return as download_url data URI
    const lines = [
      'Saint Academy — Student Financial Statement',
      `Student,${student.full_name}`,
      `Admission No,${student.admission_no || ''}`,
      `Session,${session.name} ${session.term}`,
      `Total Fees,${invTotals.total}`,
      `Total Paid,${payTotals.paid}`,
      `Balance,${Math.max(0, invTotals.total - payTotals.paid)}`
    ].join('\r\n');
    const dataUri = 'data:text/csv;charset=utf-8,' + encodeURIComponent(lines);

    res.json({ statement_url: dataUri });
  } catch (err) { next(err); }
});

// ============================================================
// BURSARY — FINANCIAL RECORDS
// ============================================================
app.get('/api/bursar/financial-records', requireBursaryAuth, async (req, res, next) => {
  try {
    const session = await bursarCurrentSession();
    const statusFilter = String(req.query?.status || '').trim().toLowerCase();
    const typeFilter = String(req.query?.type || '').trim().toLowerCase();
    const q = String(req.query?.q || '').trim().toLowerCase();

    const { data: invoices } = await supabase.from('invoices')
      .select('id, reference, student_name, amount, status, created_at, session')
      .order('created_at', { ascending: false }).limit(500);
    const { data: receipts } = await supabase.from('receipts')
      .select('id, reference, student_name, amount, status, created_at, session')
      .order('created_at', { ascending: false }).limit(500);

    let items = [
      ...(invoices || []).map(i => ({ ...i, type: 'invoice' })),
      ...(receipts || []).map(r => ({ ...r, type: 'receipt' }))
    ];
    items.sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0));

    if (statusFilter) items = items.filter(x => String(x.status || '').toLowerCase() === statusFilter);
    if (typeFilter) items = items.filter(x => x.type === typeFilter);
    if (q) items = items.filter(x =>
      String(x.reference || '').toLowerCase().includes(q) ||
      String(x.student_name || '').toLowerCase().includes(q));

    const { data: payRows } = await supabase.from('payments').select('amount, status');
    const income = (payRows || []).filter(p => String(p.status || '').toLowerCase() === 'successful')
      .reduce((s, p) => s + Number(p.amount || 0), 0);
    const { data: invAll } = await supabase.from('invoices').select('amount');
    const totalAssigned = (invAll || []).reduce((s, i) => s + Number(i.amount || 0), 0);

    const { data: sessionRows } = await supabase.from('sessions').select('name').order('name', { ascending: false });
    const { data: classRows } = await supabase.from('classes').select('id, class_code, class_name, level');

    res.json({
      session: session.name,
      term: session.term,
      filters: {
        sessions: (sessionRows || []).map(s => s.name).filter(Boolean),
        terms: ['1st Term', '2nd Term', '3rd Term'],
        sections: [...new Set((classRows || []).map(c => levelToSection(c.level)).filter(Boolean))].map(id => ({ id, name: id.charAt(0).toUpperCase() + id.slice(1) }))
      },
      summary: {
        invoices_generated: (invoices || []).length,
        receipts_issued: (receipts || []).length,
        total_income: income,
        outstanding_fees: Math.max(0, totalAssigned - income)
      },
      documents: items.map(d => ({
        id: d.id,
        reference: d.reference || d.id,
        type: d.type,
        status: d.status || (d.type === 'receipt' ? 'issued' : 'issued'),
        student_name: d.student_name || 'Unknown',
        amount: Number(d.amount || 0),
        created_at: d.created_at
      }))
    });
  } catch (err) { next(err); }
});

app.post('/api/bursar/invoices', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.student_id) throw badRequest('student_id is required');
    const student = await bursarStudentById(b.student_id);
    if (!student) throw notFound('Student not found');

    const payload = {
      student_id: student.id,
      student_name: student.full_name,
      class_name: student.class || null,
      session: b.session || null,
      term: b.term || null,
      fee_category_id: b.fee_category_id || null,
      amount: Number(b.amount || 0),
      due_date: b.due_date || null,
      note: b.note || null,
      status: 'issued',
      reference: `SA-INV-${Date.now()}`,
      created_by: req.staff?.full_name || 'Bursar',
      created_at: new Date().toISOString()
    };
    const { data, error } = await supabase.from('invoices').insert(payload).select().single();
    if (error) throw error;
    res.status(201).json({ ok: true, invoice: data, invoice_url: data.url || null });
  } catch (err) { next(err); }
});

app.post('/api/bursar/receipts', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.payment_id) throw badRequest('payment_id is required');

    const { data: payment } = await supabase
      .from('payments')
      .select('*')
      .eq('id', b.payment_id)
      .maybeSingle();
    if (!payment) throw notFound('Payment not found');
    if (String(payment.status || '').toLowerCase() !== 'successful') {
      throw badRequest('Receipts can only be issued for verified payments');
    }

    const reference = `SA-RCP-${Date.now()}`;
    const payload = {
      payment_id: payment.id,
      student_id: payment.student_id,
      student_name: payment.student_name,
      amount: Number(payment.amount || 0),
      reference,
      status: 'issued',
      note: b.note || null,
      created_by: req.staff?.full_name || 'Bursar',
      created_at: new Date().toISOString()
    };

    const { data, error } = await supabase
      .from('receipts')
      .insert(payload)
      .select()
      .single();
    if (error) throw error;

    // Build printable HTML (same idea as documents/:id)
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>RECEIPT ${reference}</title>
<style>body{font-family:system-ui;padding:2rem;color:#142B4A}
h1{margin:0 0 .5rem}.muted{color:#6B7C93}
table{margin-top:1.5rem;border-collapse:collapse;width:100%}
td,th{padding:.4rem .6rem;border-bottom:1px solid #E2E8F0;text-align:left}</style></head><body>
<h1>Saint Academy — RECEIPT</h1>
<p class="muted">Ref: ${reference}</p>
<table>
<tr><th>Student</th><td>${payment.student_name || '—'}</td></tr>
<tr><th>Class</th><td>${payment.class_name || '—'}</td></tr>
<tr><th>Amount</th><td>₦${Number(payment.amount || 0).toLocaleString()}</td></tr>
<tr><th>Payment ref</th><td>${payment.reference || '—'}</td></tr>
<tr><th>Method</th><td>${payment.method || '—'}</td></tr>
<tr><th>Date</th><td>${new Date().toISOString().slice(0, 10)}</td></tr>
${b.note ? `<tr><th>Note</th><td>${String(b.note)}</td></tr>` : ''}
</table>
<p class="muted" style="margin-top:2rem">Generated by Bursary Portal</p>
</body></html>`;

    const receipt_url = 'data:text/html;charset=utf-8,' + encodeURIComponent(html);

    // Optional: store for later View
    await supabase.from('receipts').update({ url: receipt_url }).eq('id', data.id);

    res.status(201).json({
      ok: true,
      receipt: { ...data, url: receipt_url },
      receipt_url,
      url: receipt_url
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/documents/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const id = req.params.id;

    let doc = null;
    let kind = null;

    const { data: inv } = await supabase.from('invoices').select('*').eq('id', id).maybeSingle();
    if (inv) { doc = inv; kind = 'invoice'; }
    if (!doc) {
      const { data: rec } = await supabase.from('receipts').select('*').eq('id', id).maybeSingle();
      if (rec) { doc = rec; kind = 'receipt'; }
    }
    if (!doc) throw notFound('Document not found');

    // Prefer stored file URL if you add one later
    if (doc.url) {
      return res.json({
        download_url: doc.url,
        document_url: doc.url,
        url: doc.url,
        type: kind
      });
    }

    // Fallback: simple printable HTML as data URL
    const title = kind === 'invoice' ? 'INVOICE' : 'RECEIPT';
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${title} ${doc.reference || ''}</title>
      <style>body{font-family:system-ui;padding:2rem;color:#142B4A}
      h1{margin:0 0 .5rem} .muted{color:#6B7C93} table{margin-top:1.5rem;border-collapse:collapse;width:100%}
      td,th{padding:.4rem .6rem;border-bottom:1px solid #E2E8F0;text-align:left}</style></head><body>
      <h1>Saint Academy — ${title}</h1>
      <p class="muted">Ref: ${doc.reference || id}</p>
      <table>
        <tr><th>Student</th><td>${doc.student_name || '—'}</td></tr>
        <tr><th>Amount</th><td>₦${Number(doc.amount || 0).toLocaleString()}</td></tr>
        <tr><th>Status</th><td>${doc.status || '—'}</td></tr>
        <tr><th>Date</th><td>${(doc.created_at || '').slice(0, 10)}</td></tr>
        ${doc.note ? `<tr><th>Note</th><td>${doc.note}</td></tr>` : ''}
      </table>
      <p class="muted" style="margin-top:2rem">Generated by Bursary Portal</p>
      </body></html>`;
    const dataUrl = 'data:text/html;charset=utf-8,' + encodeURIComponent(html);

    res.json({
      download_url: dataUrl,
      document_url: dataUrl,
      url: dataUrl,
      type: kind
    });
  } catch (err) {
    next(err);
  }
});

// Reports — generic handler supporting income / outstanding / collection
app.get('/api/bursar/reports/:report', requireBursaryAuth, async (req, res, next) => {
  try {
    const report = String(req.params.report || '').toLowerCase();
    const format = String(req.query?.format || 'csv').toLowerCase();
    const sessionFilter = String(req.query?.session || '').trim();
    const sectionFilter = String(req.query?.section || '').trim().toLowerCase();

    const { data: payRows } = await supabase.from('payments')
      .select('id, student_name, class_name, amount, status, session, created_at, category_name');
    const rows = payRows || [];

    let filtered = rows;
    if (sessionFilter) filtered = filtered.filter(r => !r.session || r.session === sessionFilter);
    if (sectionFilter) {
      const { data: classRows } = await supabase.from('classes').select('class_name, level');
      const allowed = new Set((classRows || []).filter(c => levelToSection(c.level) === sectionFilter).map(c => c.class_name));
      filtered = filtered.filter(r => allowed.has(r.class_name));
    }

    let headers = [], csvRows = [];
    if (report === 'income') {
      headers = ['Student', 'Class', 'Category', 'Amount', 'Status', 'Date'];
      const success = filtered.filter(r => String(r.status || '').toLowerCase() === 'successful');
      csvRows = success.map(r => [r.student_name || '', r.class_name || '', r.category_name || '', Number(r.amount || 0), r.status || '', r.created_at ? String(r.created_at).slice(0, 10) : '']);
    } else if (report === 'outstanding') {
      headers = ['Student', 'Class', 'Amount', 'Status', 'Date'];
      const pending = filtered.filter(r => String(r.status || '').toLowerCase() !== 'successful');
      csvRows = pending.map(r => [r.student_name || '', r.class_name || '', Number(r.amount || 0), r.status || '', r.created_at ? String(r.created_at).slice(0, 10) : '']);
    } else if (report === 'collection') {
      headers = ['Class', 'Collected'];
      const byClass = {};
      for (const r of filtered) {
        if (String(r.status || '').toLowerCase() !== 'successful') continue;
        byClass[r.class_name || '—'] = (byClass[r.class_name || '—'] || 0) + Number(r.amount || 0);
      }
      csvRows = Object.entries(byClass).map(([k, v]) => [k, v]);
    } else {
      throw badRequest('Unknown report type');
    }

    const esc = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const csv = [headers, ...csvRows].map(r => r.map(esc).join(',')).join('\r\n');
    const dataUri = 'data:text/csv;charset=utf-8,' + encodeURIComponent(csv);

    res.json({ download_url: dataUri, report, format });
  } catch (err) { next(err); }
});

// ============================================================
// BURSARY — SHARED LOOKUPS (students, categories, classes)
// ============================================================
app.get('/api/bursar/students', requireBursaryAuth, async (req, res, next) => {
  try {
    const pageSize = Math.min(500, Math.max(1, parseInt(req.query?.page_size || '100', 10) || 100));
    const { data, error } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .order('full_name').limit(pageSize);
    if (error) throw error;
    res.json({ items: (data || []).map(s => ({ id: s.id, full_name: s.full_name, admission_number: s.admission_no, class_name: s.class || '' })) });
  } catch (err) { next(err); }
});

app.get('/api/bursar/fee-categories', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('fee_categories').select('id, name').order('name');
    if (error) throw error;
    res.json({ items: data || [] });
  } catch (err) { next(err); }
});

app.get('/api/bursar/classes', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: classRows, error } = await supabase
      .from('classes')
      .select('id, class_code, class_name, level, arm, status')
      .order('level')
      .order('class_name');
    if (error) throw error;

    const items = (classRows || [])
      .filter(c => !c.status || String(c.status).toLowerCase() === 'active')
      .map(c => {
        const section = levelToSection(c.level);
        return {
          id: c.id,
          name: c.class_name || c.class_code || 'Class',
          class_name: c.class_name || c.class_code || 'Class',
          code: c.class_code || null,
          class_code: c.class_code || null,
          section,
          level: c.level || null,
          arm: c.arm || null,
          status: c.status || 'Active'
        };
      });

    res.json({ items, classes: items, count: items.length });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// BURSARY — PROFILE
// ============================================================
app.get('/api/bursar/profile', requireBursaryAuth, (req, res) => {
  const s = req.staff || {};
  res.json({
    id: s.id,
    full_name: s.full_name || 'Bursar',
    email: s.email || '',
    phone: s.primary_phone || '',
    role: s.role || 'Bursar',
    avatar_url: s.avatar_url || null
  });
});

app.put('/api/bursar/profile', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.full_name !== undefined) updates.full_name = b.full_name;
    if (b.phone !== undefined) updates.primary_phone = b.phone;
    if (b.email !== undefined) updates.email = b.email;
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('staff').update(updates).eq('id', req.staffId).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Profile updated', profile: sanitizeStaff(data) });
  } catch (err) { next(err); }
});

app.post('/api/bursar/profile/change-password', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.current_password || !b.new_password) throw badRequest('current_password and new_password are required');
    if (b.new_password !== b.confirm_password) throw badRequest('Passwords do not match');

    const { data: row } = await supabase.from('staff').select('password_hash').eq('id', req.staffId).maybeSingle();
    if (!row) throw notFound('Staff not found');
    const ok = await verifyDbPassword(b.current_password, row.password_hash);
    if (!ok) throw unauthorized('Current password is incorrect');

    const password_hash = await hashDbPassword(b.new_password);
    const { error } = await supabase.from('staff').update({ password_hash }).eq('id', req.staffId);
    if (error) throw error;
    res.json({ ok: true, message: 'Password changed' });
  } catch (err) { next(err); }
});

app.post('/api/bursar/profile/avatar', requireBursaryAuth, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) throw badRequest('file is required');
    const ext = (req.file.originalname.split('.').pop() || 'png').toLowerCase();
    const path = `bursar-${req.staffId}-${Date.now()}.${ext}`;
    const { error: upErr } = await supabase.storage.from('avatars').upload(path, req.file.buffer, { contentType: req.file.mimetype, upsert: true });
    if (upErr) throw upErr;
    const url = await signedUrlFor('avatars', path, 60 * 60 * 24 * 365);
    await supabase.from('staff').update({ avatar_url: url }).eq('id', req.staffId);
    res.json({ ok: true, avatar_url: url });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — REPORTS & ANALYTICS
// ============================================================
app.get('/api/admin/reports/overview', requireAdminAuth, async (req, res, next) => {
  try {
    const { count: studentCount } = await supabase.from('students').select('id', { count: 'exact', head: true }).eq('status', 'Active');
    const { count: staffCount } = await supabase.from('staff').select('id', { count: 'exact', head: true }).eq('status', 'Active');

    const REPORT_TEMPLATES = {
      students: 6,
      staff: 4,
      attendance: 4,
      academic: 5,
      classes: 3,
      school: 2
    };
    const available = Object.values(REPORT_TEMPLATES).reduce((a, b) => a + b, 0);

    // Generated reports history (stored in a `generated_reports` table)
    let recent = [];
    let generated = 0;
    try {
      const { data: rows, count } = await supabase.from('generated_reports')
        .select('*', { count: 'exact' })
        .order('created_at', { ascending: false })
        .limit(10);
      generated = count || 0;
      recent = (rows || []).map(r => ({
        name: r.name || r.title,
        format: r.format || 'pdf',
        created_at: r.created_at,
        download_url: r.download_url || null
      }));
    } catch (_) {}

    const { data: sessions } = await supabase.from('sessions').select('name').order('name', { ascending: false });
    const { data: currentSession } = await supabase.from('sessions').select('name').eq('current', true).limit(1);

    res.json({
      stats: {
        available,
        generated,
        students: studentCount || 0,
        staff: staffCount || 0
      },
      categories: REPORT_TEMPLATES,
      recent,
      sessions: (sessions || []).map(s => s.name),
      session: currentSession?.[0]?.name || '2026/2027'
    });
  } catch (err) { next(err); }
});

app.get('/api/admin/reports/generate', requireAdminAuth, async (req, res, next) => {
  try {
    const category = String(req.query?.category || '').trim();
    const type = String(req.query?.type || '').trim();
    const section = String(req.query?.section || '').trim().toLowerCase();
    const session = String(req.query?.session || '').trim();
    const format = String(req.query?.format || 'csv').trim().toLowerCase();
    const dateRange = String(req.query?.date_range || '').trim();

    if (!category || !type) throw badRequest('category and type are required');

    // Build report data based on category
    let headers = [];
    let rows = [];
    let reportName = type;

    if (category === 'students') {
      let query = supabase.from('students').select('full_name, admission_no, class, level, status, gender, dob, admission_date').eq('status', 'Active').order('full_name');
      if (section) {
        const codes = await classCodesForSection(section);
        if (codes && codes.length > 0) query = query.in('class', codes);
      }
      const { data } = await query.limit(5000);
      headers = ['Full Name', 'Admission No', 'Class', 'Level', 'Status', 'Gender', 'Date of Birth', 'Admission Date'];
      rows = (data || []).map(s => [
        s.full_name || '', s.admission_no || '', s.class || '', s.level || '',
        s.status || '', s.gender || '', s.dob ? String(s.dob).slice(0, 10) : '',
        s.admission_date ? String(s.admission_date).slice(0, 10) : ''
      ]);
      reportName = `Student ${type.replace(/_/g, ' ')}`;
    } else if (category === 'staff') {
      const { data } = await supabase.from('staff').select('full_name, staff_id, role, department, status, email, primary_phone, employment_date').order('full_name').limit(5000);
      headers = ['Full Name', 'Staff No', 'Role', 'Department', 'Status', 'Email', 'Phone', 'Employment Date'];
      rows = (data || []).map(s => [
        s.full_name || '', s.staff_id || '', s.role || '', s.department || '',
        s.status || '', s.email || '', s.primary_phone || '',
        s.employment_date ? String(s.employment_date).slice(0, 10) : ''
      ]);
      reportName = `Staff ${type.replace(/_/g, ' ')}`;
    } else if (category === 'attendance') {
      let query = supabase.from('attendance').select('date, status, students:student_id ( full_name, admission_no, class )').order('date', { ascending: false });
      if (dateRange) {
        const parts = dateRange.split(' to ').map(p => p.trim());
        if (parts.length === 2 && isValidDateString(parts[0]) && isValidDateString(parts[1])) {
          query = query.gte('date', parts[0]).lte('date', parts[1]);
        }
      }
      const { data } = await query.limit(5000);
      headers = ['Date', 'Student', 'Admission No', 'Class', 'Status'];
      rows = (data || []).map(r => [
        r.date || '', r.students?.full_name || '', r.students?.admission_no || '',
        r.students?.class || '', r.status || ''
      ]);
      reportName = `Attendance ${type.replace(/_/g, ' ')}`;
    } else if (category === 'academic') {
      let query = supabase.from('academic_results')
        .select('session, term, ca_score, exam_score, total_score, grade, published, students:student_id ( full_name, admission_no, class ), subjects:subject_id ( name )')
        .order('session', { ascending: false }).order('term', { ascending: true });
      if (section) {
        const codes = await classCodesForSection(section);
        if (codes && codes.length > 0) query = query.in('students.class', codes);
      }
      const { data } = await query.limit(5000);
      headers = ['Session', 'Term', 'Student', 'Admission No', 'Class', 'Subject', 'CA', 'Exam', 'Total', 'Grade', 'Published'];
      rows = (data || []).map(r => [
        r.session || '', r.term || '', r.students?.full_name || '', r.students?.admission_no || '',
        r.students?.class || '', r.subjects?.name || '', r.ca_score ?? '', r.exam_score ?? '',
        r.total_score ?? '', r.grade || '', r.published ? 'Yes' : 'No'
      ]);
      reportName = `Academic ${type.replace(/_/g, ' ')}`;
    } else if (category === 'classes') {
      const { data } = await supabase.from('classes').select('class_code, class_name, level, arm, room, capacity, status').order('class_name').limit(500);
      headers = ['Class Code', 'Class Name', 'Level', 'Arm', 'Room', 'Capacity', 'Status'];
      rows = (data || []).map(c => [
        c.class_code || '', c.class_name || '', c.level || '', c.arm || '',
        c.room || '', c.capacity ?? '', c.status || 'Active'
      ]);
      reportName = `Class ${type.replace(/_/g, ' ')}`;
    } else if (category === 'school') {
      const { data } = await supabase.from('school_events').select('title, category, event_date, end_date, location, status').order('event_date', { ascending: false }).limit(500);
      headers = ['Title', 'Category', 'Start Date', 'End Date', 'Location', 'Status'];
      rows = (data || []).map(e => [
        e.title || '', e.category || '', e.event_date || '', e.end_date || '',
        e.location || '', e.status || ''
      ]);
      reportName = `School ${type.replace(/_/g, ' ')}`;
    }

    // Generate CSV (for xlsx and pdf, return CSV or use a library)
    const esc = (v) => { const str = String(v ?? ''); return /[",\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str; };
    const csv = [headers, ...rows].map(r => r.map(esc).join(',')).join('\r\n');

    // Record in history
    try {
      await supabase.from('generated_reports').insert({
        name: reportName,
        category,
        type,
        section: section || null,
        session: session || null,
        format,
        created_by: req.staff?.full_name || 'Admin'
      });
    } catch (_) {}

    const filename = `${reportName.replace(/\s+/g, '_')}_${new Date().toISOString().slice(0, 10)}.csv`;
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.status(200).send(csv);
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — USERS & ACCOUNTS
// ============================================================

const OWNER_EMAIL = (process.env.OWNER_EMAIL || 'sachatroger6@gmail.com').trim().toLowerCase();

function isOwnerIdentity(user) {
  if (!user) return false;
  const role = String(user.role || '').trim().toLowerCase();
  const email = String(user.email || '').trim().toLowerCase();
  return role === 'owner' || email === OWNER_EMAIL;
}

app.get('/api/admin/users', requireAdminAuth, async (req, res, next) => {
  try {
    const filter = String(req.query?.filter || 'all').trim().toLowerCase();
    const status = String(req.query?.status || '').trim();
    const q = String(req.query?.q || '').trim().toLowerCase();

    const [
      { data: users, error: usersErr },
      { data: staffRows, error: staffErr },
      { data: parentRows, error: parentsErr }
    ] = await Promise.all([
      supabase.from('users').select('id, full_name, email, role, status'),
      supabase.from('staff').select('id, full_name, email, role, status'),
      supabase.from('parents').select('id, full_name, email, status')
    ]);
    if (usersErr) throw usersErr;
    if (staffErr) throw staffErr;
    if (parentsErr) throw parentsErr;

    const byEmail = new Map();
    const addUser = (entry) => {
      const key = String(entry.email || '').trim().toLowerCase() || `${entry.source}:${entry.id}`;
      if (!byEmail.has(key)) byEmail.set(key, entry);
    };

    for (const u of users || []) {
      const roleNorm = String(u.role || '').trim().toLowerCase();
      const owner = isOwnerIdentity(u);
      const isParent = roleNorm === 'parent';
      const isAdmin = !owner && ['principal', 'administrator', 'admin', 'bursar'].includes(roleNorm);

      addUser({
        id: u.id,
        full_name: u.full_name,
        email: u.email,
        role: owner ? 'Owner' : isParent ? 'Parent' : isAdmin ? 'Principal' : (u.role || 'Staff'),
        status: u.status || 'Active',
        is_owner: owner,
        is_admin: isAdmin,
        is_parent: isParent,
        account_type: owner || isAdmin ? 'admin' : isParent ? 'parent' : 'staff',
        source: 'users'
      });
    }

    for (const s of staffRows || []) {
      const roleNorm = String(s.role || '').trim().toLowerCase();
      const owner = isOwnerIdentity(s);
      const isParent = roleNorm === 'parent';
      const isAdmin = !owner && ['principal', 'administrator', 'admin', 'bursar'].includes(roleNorm);

      addUser({
        id: s.id,
        full_name: s.full_name,
        email: s.email,
        role: owner ? 'Owner' : isParent ? 'Parent' : isAdmin ? 'Principal' : (s.role || 'Staff'),
        status: s.status || 'Active',
        is_owner: owner,
        is_admin: isAdmin,
        is_parent: isParent,
        account_type: owner || isAdmin ? 'admin' : isParent ? 'parent' : 'staff',
        source: 'staff'
      });
    }

    for (const p of parentRows || []) {
      addUser({
        id: p.id,
        full_name: p.full_name,
        email: p.email,
        role: 'Parent',
        status: p.status || 'Active',
        is_owner: false,
        is_admin: false,
        is_parent: true,
        account_type: 'parent',
        source: 'parents'
      });
    }

    const allUsers = Array.from(byEmail.values());

    let filtered = allUsers;
    if (filter === 'staff') filtered = filtered.filter(u => u.account_type === 'staff');
    else if (filter === 'parents') filtered = filtered.filter(u => u.account_type === 'parent');
    else if (filter === 'admins') filtered = filtered.filter(u => u.account_type === 'admin' || u.is_owner);

    if (status) {
      filtered = filtered.filter(u => String(u.status || '').toLowerCase() === status.toLowerCase());
    }
    if (q) {
      filtered = filtered.filter(u =>
        String(u.full_name || '').toLowerCase().includes(q) ||
        String(u.email || '').toLowerCase().includes(q)
      );
    }

    filtered.sort((a, b) => (b.is_owner ? 1 : 0) - (a.is_owner ? 1 : 0));

    const ownerRecord = allUsers.find(u => u.is_owner) || null;

    res.json({
      owner: ownerRecord ? { id: ownerRecord.id, full_name: ownerRecord.full_name, email: ownerRecord.email } : null,
      users: filtered,
      stats: {
        total: allUsers.length,
        active: allUsers.filter(u => String(u.status || '').toLowerCase() === 'active').length,
        staff: allUsers.filter(u => u.account_type === 'staff').length,
        parents: allUsers.filter(u => u.account_type === 'parent').length
      }
    });
  } catch (err) { next(err); }
});

// Create user (staff or parent)
app.post('/api/admin/users', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const accountType = String(b.account_type || 'staff').toLowerCase();
    const fullName = String(b.full_name || '').trim();
    const email = String(b.email || '').trim().toLowerCase();

    if (!fullName) throw badRequest('full_name is required');
    if (!email) throw badRequest('email is required');

    // Ensure email is not already used
    const { data: dupUser } = await supabase.from('users').select('id').ilike('email', email).maybeSingle();
    if (dupUser) throw badRequest('A user with that email already exists');
    const { data: dupStaff } = await supabase.from('staff').select('id').ilike('email', email).maybeSingle();
    if (dupStaff) throw badRequest('A staff member with that email already exists');
    const { data: dupParent } = await supabase.from('parents').select('id').ilike('email', email).maybeSingle();
    if (dupParent) throw badRequest('A parent with that email already exists');

    if (accountType === 'staff') {
      const staffNo = await generateStaffNo();
      const tempPassword = 'ChangeMe123!';
      const password_hash = await hashDbPassword(tempPassword);
      const { data, error } = await supabase.from('staff').insert({
        staff_id: staffNo,
        full_name: fullName,
        email,
        primary_phone: b.phone || null,
        role: b.role || 'Teacher',
        status: 'Active',
        password_hash
      }).select().single();
      if (error) throw error;
      return res.status(201).json({ ok: true, message: 'Staff user created', user: { id: data.id, full_name: data.full_name, email: data.email } });
    }

    if (accountType === 'parent') {
      const parentCode = await generateParentCode();
      const tempPassword = 'ChangeMe123!';
      const password_hash = await hashDbPassword(tempPassword);
      const { data, error } = await supabase.from('parents').insert({
        parent_id: parentCode,
        full_name: fullName,
        email,
        primary_phone: b.phone || null,
        relationship: b.relationship || 'Parent',
        status: 'Active',
        password_hash
      }).select().single();
      if (error) throw error;

      if (b.student_id) {
        await supabase.from('students').update({ parent_id: data.id }).eq('id', b.student_id);
      }
      return res.status(201).json({ ok: true, message: 'Parent user created', user: { id: data.id, full_name: data.full_name, email: data.email } });
    }

    throw badRequest('account_type must be staff or parent');
  } catch (err) { next(err); }
});

// Deactivate user — OWNER IS PROTECTED
app.post('/api/admin/users/:id/deactivate', requireAdminAuth, async (req, res, next) => {
  try {
    const id = req.params.id;
    const source = String(req.query?.source || req.body?.source || '').trim();

    // Check across all tables and reject owner
    const [{ data: u }, { data: s }, { data: p }] = await Promise.all([
      supabase.from('users').select('id, full_name, email, role, is_owner').eq('id', id).maybeSingle(),
      supabase.from('staff').select('id, full_name, email, role').eq('id', id).maybeSingle(),
      supabase.from('parents').select('id, full_name, email').eq('id', id).maybeSingle()
    ]);

    if (u && isOwnerIdentity(u)) throw forbidden('The School Owner account is permanently protected and cannot be deactivated.');
    if (s && isOwnerIdentity(s)) throw forbidden('The School Owner account is permanently protected and cannot be deactivated.');

    if (u) {
      const { error } = await supabase.from('users').update({ status: 'Inactive' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'User deactivated' });
    }
    if (s) {
      const { error } = await supabase.from('staff').update({ status: 'Inactive' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'Staff deactivated' });
    }
    if (p) {
      const { error } = await supabase.from('parents').update({ status: 'Inactive' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'Parent deactivated' });
    }
    throw notFound('User not found');
  } catch (err) { next(err); }
});

// Activate user
app.post('/api/admin/users/:id/activate', requireAdminAuth, async (req, res, next) => {
  try {
    const id = req.params.id;
    const [{ data: u }, { data: s }, { data: p }] = await Promise.all([
      supabase.from('users').select('id, is_owner').eq('id', id).maybeSingle(),
      supabase.from('staff').select('id').eq('id', id).maybeSingle(),
      supabase.from('parents').select('id').eq('id', id).maybeSingle()
    ]);

    if (u && isOwnerIdentity(u)) throw forbidden('The School Owner account cannot be modified.');

    if (u) {
      const { error } = await supabase.from('users').update({ status: 'Active' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'User activated' });
    }
    if (s) {
      const { error } = await supabase.from('staff').update({ status: 'Active' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'Staff activated' });
    }
    if (p) {
      const { error } = await supabase.from('parents').update({ status: 'Active' }).eq('id', id);
      if (error) throw error;
      return res.json({ ok: true, message: 'Parent activated' });
    }
    throw notFound('User not found');
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — PROFILE
// ============================================================

// Helper: get the current admin's identity (from staff or users)
async function getAdminProfileRecord(req) {
  const id = req.staff?.id;
  const source = req.staffSource || 'staff';
  if (!id) return null;
  const table = source === 'users' ? 'users' : 'staff';
  const { data } = await supabase.from(table).select('*').eq('id', id).maybeSingle();
  return data ? { ...data, _source: source } : null;
}

app.get('/api/admin/profile', requireAdminAuth, async (req, res, next) => {
  try {
    const record = await getAdminProfileRecord(req);
    if (!record) throw notFound('Profile not found');

    res.json({
      id: record.id,
      full_name: record.full_name,
      first_name: record.first_name || null,
      last_name: record.last_name || null,
      email: record.email || null,
      phone: record.primary_phone || null,
      role: record.role || 'Admin',
      job_title: record.role === 'owner' ? 'School Owner' : record.role === 'principal' ? 'Principal' : (record.department || 'Administrator'),
      admin_id: record.user_code || record.staff_id || `SA-ADMIN-${String(record.id).slice(0, 3).toUpperCase()}`,
      verified: !!record.email,
      status: record.status || 'Active',
      two_factor_enabled: !!record.two_factor_enabled,
      last_login: record.last_login || null,
      created_at: record.created_at || null,
      last_password_change: record.password_changed_at || null
    });
  } catch (err) { next(err); }
});

app.patch('/api/admin/profile', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.first_name !== undefined) updates.first_name = b.first_name || null;
    if (b.last_name !== undefined) updates.last_name = b.last_name || null;
    if (b.full_name !== undefined) updates.full_name = b.full_name;
    if (b.email !== undefined) {
      const email = String(b.email || '').trim().toLowerCase();
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw badRequest('Invalid email address');
      updates.email = email || null;
    }
    if (b.phone !== undefined) updates.primary_phone = b.phone || null;

    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');
    updates.updated_at = new Date().toISOString();

    const table = req.staffSource === 'users' ? 'users' : 'staff';
    const { data, error } = await supabase.from(table).update(updates).eq('id', req.staff.id).select().single();
    if (error) throw error;

    res.json({ ok: true, message: 'Profile updated', profile: { id: data.id, full_name: data.full_name, email: data.email } });
  } catch (err) { next(err); }
});

app.post('/api/admin/profile/password', requireAdminAuth, async (req, res, next) => {
  try {
    const { current_password, new_password } = req.body || {};
    if (!current_password || !new_password) throw badRequest('current_password and new_password are required');
    if (String(new_password).length < 8) throw badRequest('New password must be at least 8 characters');

    const record = await getAdminProfileRecord(req);
    if (!record) throw notFound('Profile not found');

    const ok = await verifyDbPassword(current_password, record.password_hash);
    if (!ok) throw unauthorized('Current password is incorrect');

    const password_hash = await hashDbPassword(new_password);
    const table = req.staffSource === 'users' ? 'users' : 'staff';
    const { error } = await supabase.from(table).update({
      password_hash,
      password_changed_at: new Date().toISOString()
    }).eq('id', req.staff.id);
    if (error) throw error;

    res.json({ ok: true, message: 'Password updated successfully' });
  } catch (err) { next(err); }
});

app.post('/api/admin/profile/2fa', requireAdminAuth, async (req, res, next) => {
  try {
    const enabled = req.body?.enabled !== false;
    const table = req.staffSource === 'users' ? 'users' : 'staff';
    const { error } = await supabase.from(table).update({ two_factor_enabled: enabled }).eq('id', req.staff.id);
    if (error) throw error;
    res.json({ ok: true, message: enabled ? 'Two-factor authentication enabled' : 'Two-factor authentication disabled', enabled });
  } catch (err) { next(err); }
});

app.get('/api/admin/profile/sessions', requireAdminAuth, async (req, res, next) => {
  try {
    // If you have a sessions table, query it. Otherwise return a single current session.
    let sessions = [];
    try {
      const { data } = await supabase.from('admin_sessions')
        .select('*').eq('staff_id', req.staff.id)
        .order('last_active', { ascending: false }).limit(20);
      sessions = (data || []).map(s => ({
        device: s.device || s.user_agent || 'Unknown device',
        location: s.location || s.ip_address || '—',
        last_active: s.last_active || s.created_at,
        is_current: s.session_id === req.headers['x-session-id'],
        is_mobile: /mobile|android|iphone/i.test(s.device || '')
      }));
    } catch (_) {
      // Fallback: single current session
      sessions = [{
        device: 'This device',
        location: 'Current session',
        last_active: new Date().toISOString(),
        is_current: true,
        is_mobile: false
      }];
    }
    res.json({ sessions });
  } catch (err) { next(err); }
});

app.post('/api/admin/profile/sessions/sign-out-others', requireAdminAuth, async (req, res, next) => {
  try {
    // Delete all sessions except the current one
    try {
      await supabase.from('admin_sessions')
        .delete()
        .eq('staff_id', req.staff.id)
        .neq('session_id', req.headers['x-session-id'] || '');
    } catch (_) {}
    res.json({ ok: true, message: 'Other sessions signed out' });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — STAFF
// ============================================================
app.get('/api/admin/staff', requireAdminAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('staff')
      .select('id, full_name, staff_id, role, department, status')
      .order('full_name');
    if (error) throw error;

    res.json((data || []).map(s => ({
      id: s.id,
      full_name: s.full_name,
      staff_no: s.staff_id || null,
      job_title: s.role || 'Teacher',
      category: s.category || 'Teaching',
      department: s.department || null,
      status: s.status || 'Active'
    })));
  } catch (err) { next(err); }
});

app.get('/api/admin/staff/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: s, error } = await supabase.from('staff').select('*').eq('id', req.params.id).maybeSingle();
    if (error) throw error;
    if (!s) throw notFound('Staff not found');

    let documents = [];
    try {
      const { data: docs } = await supabase.from('staff_documents').select('name, url').eq('staff_id', s.id);
      documents = await Promise.all((docs || []).map(async d => ({
        name: d.name, url: d.url ? await toSignedUrl(d.url, 'staff-documents') : null
      })));
    } catch (_) {}

    res.json({
      id: s.id, full_name: s.full_name, staff_no: s.staff_id || null,
      job_title: s.role || 'Teacher', category: s.category || 'Teaching',
      department: s.department || null, status: s.status || 'Active',
      dob: s.dob ? String(s.dob).slice(0, 10) : null,
      gender: s.gender || null, phone: s.primary_phone || null,
      email: s.email || null, address: s.address || null,
      employment_date: s.employment_date ? String(s.employment_date).slice(0, 10) : null,
      needs_login: !!s.password_hash, account_status: s.status || 'Active',
      photo_url: s.photo_url ? await toSignedUrl(s.photo_url, 'staff-photos') : null,
      documents
    });
  } catch (err) { next(err); }
});

app.post('/api/admin/staff', requireAdminAuth, upload.fields([{ name: 'photo', maxCount: 1 }, { name: 'documents' }]), async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.full_name) throw badRequest('full_name is required');
    if (!b.email) throw badRequest('email is required');

    const staff_no = String(b.staff_no || '').trim() || await generateStaffNo();
    const { data: dupEmail } = await supabase.from('staff').select('id').ilike('email', b.email).maybeSingle();
    if (dupEmail) throw badRequest('A staff member with that email already exists');
    const { data: dupNo } = await supabase.from('staff').select('id').eq('staff_id', staff_no).maybeSingle();
    if (dupNo) throw badRequest('Staff number already exists');

    let password_hash = null;
    if (String(b.needs_login) === 'true' && b.password) {
      password_hash = await hashDbPassword(String(b.password));
    }

    let photo_url = null;
    const photoFile = req.files?.photo?.[0];
    if (photoFile) {
      const ext = (photoFile.originalname.split('.').pop() || 'jpg').toLowerCase();
      const path = `${staff_no}.${ext}`;
      const { error: upErr } = await supabase.storage.from('staff-photos')
        .upload(path, photoFile.buffer, { contentType: photoFile.mimetype, upsert: true });
      if (upErr) throw upErr;
      const { data: pub } = supabase.storage.from('staff-photos').getPublicUrl(path);
      photo_url = pub?.publicUrl || null;
    }

    const payload = {
      staff_id: staff_no,
      full_name: b.full_name,
      email: b.email,
      primary_phone: b.phone || b.primary_phone || null,
      gender: b.gender || null,
      dob: b.dob || null,
      address: b.address || null,
      role: b.job_title || 'Teacher',
      department: b.department || null,
      category: b.category || 'Teaching',
      employment_date: b.employment_date || null,
      status: 'Active',
      photo_url,
      password_hash
    };
    const { data: created, error } = await supabase.from('staff').insert(payload).select().single();
    if (error) throw error;

    const docFiles = req.files?.documents || [];
    for (const f of docFiles) {
      const path = `${staff_no}/docs/${Date.now()}-${f.originalname}`;
      const { error: dErr } = await supabase.storage.from('staff-documents')
        .upload(path, f.buffer, { contentType: f.mimetype, upsert: true });
      if (dErr) continue;
      const { data: pub } = supabase.storage.from('staff-documents').getPublicUrl(path);
      try {
        await supabase.from('staff_documents').insert({ staff_id: created.id, name: f.originalname, url: pub?.publicUrl || null });
      } catch (_) {}
    }

    res.status(201).json({ ok: true, message: 'Staff created', staff: { id: created.id, full_name: created.full_name, staff_no: created.staff_id } });
  } catch (err) { next(err); }
});

app.patch('/api/admin/staff/:id', requireAdminAuth, upload.fields([{ name: 'photo', maxCount: 1 }, { name: 'documents' }]), async (req, res, next) => {
  try {
    const b = req.body || {};
    const { data: existing } = await supabase.from('staff').select('*').eq('id', req.params.id).maybeSingle();
    if (!existing) throw notFound('Staff not found');

    const updates = {};
    if (b.full_name !== undefined) updates.full_name = b.full_name;
    if (b.email !== undefined) updates.email = b.email;
    if (b.phone !== undefined) updates.primary_phone = b.phone || null;
    if (b.primary_phone !== undefined) updates.primary_phone = b.primary_phone || null;
    if (b.gender !== undefined) updates.gender = b.gender || null;
    if (b.dob !== undefined) updates.dob = b.dob || null;
    if (b.address !== undefined) updates.address = b.address || null;
    if (b.staff_no !== undefined) updates.staff_id = b.staff_no;
    if (b.job_title !== undefined) updates.role = b.job_title;
    if (b.employment_date !== undefined) updates.employment_date = b.employment_date || null;
    if (b.category !== undefined) updates.category = b.category;
    if (b.department !== undefined) updates.department = b.department || null;

    const photoFile = req.files?.photo?.[0];
    if (photoFile) {
      const ext = (photoFile.originalname.split('.').pop() || 'jpg').toLowerCase();
      const path = `${existing.staff_id}.${ext}`;
      const { error: upErr } = await supabase.storage.from('staff-photos')
        .upload(path, photoFile.buffer, { contentType: photoFile.mimetype, upsert: true });
      if (!upErr) {
        const { data: pub } = supabase.storage.from('staff-photos').getPublicUrl(path);
        updates.photo_url = pub?.publicUrl || existing.photo_url;
      }
    }

    if (Object.keys(updates).length === 0 && !photoFile && !(req.files?.documents?.length)) {
      throw badRequest('No valid fields provided');
    }
    updates.updated_at = new Date().toISOString();

    const { data, error } = await supabase.from('staff').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    const docFiles = req.files?.documents || [];
    for (const f of docFiles) {
      const path = `${existing.staff_id}/docs/${Date.now()}-${f.originalname}`;
      const { error: dErr } = await supabase.storage.from('staff-documents')
        .upload(path, f.buffer, { contentType: f.mimetype, upsert: true });
      if (dErr) continue;
      const { data: pub } = supabase.storage.from('staff-documents').getPublicUrl(path);
      try {
        await supabase.from('staff_documents').insert({ staff_id: existing.id, name: f.originalname, url: pub?.publicUrl || null });
      } catch (_) {}
    }

    res.json({ ok: true, message: 'Staff updated', staff: { id: data.id, full_name: data.full_name, staff_no: data.staff_id } });
  } catch (err) { next(err); }
});

app.post('/api/admin/staff/:id/deactivate', requireAdminAuth, async (req, res, next) => {
  try {
    const reason = String(req.body?.reason || '').trim();
    const { data, error } = await supabase.from('staff').update({ status: 'Inactive' }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Staff deactivated', reason: reason || null, staff: { id: data.id, full_name: data.full_name, status: data.status } });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — SUBJECTS
// ============================================================
app.get('/api/admin/subjects', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: subjects, error } = await supabase.from('subjects')
      .select('id, name, code, level, description, status')
      .order('name');
    if (error) throw error;

    let linksBySubject = {};
    try {
      const { data: links } = await supabase.from('subject_classes').select('subject_id, class_id');
      for (const l of links || []) {
        if (!linksBySubject[l.subject_id]) linksBySubject[l.subject_id] = [];
        linksBySubject[l.subject_id].push(l.class_id);
      }
    } catch (_) {}

    res.json((subjects || []).map(s => ({
      id: s.id,
      name: s.name,
      code: s.code || null,
      sections: s.level ? [String(s.level)] : [],
      description: s.description || null,
      status: s.status || 'Active',
      class_ids: linksBySubject[s.id] || []
    })));
  } catch (err) { next(err); }
});

app.post('/api/admin/subjects', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    if (!b.name) throw badRequest('name is required');
    if (!b.code) throw badRequest('code is required');

    const { data: dup } = await supabase.from('subjects').select('id').ilike('code', b.code).maybeSingle();
    if (dup) throw badRequest('Subject code already exists');

    const sections = Array.isArray(b.sections) ? b.sections : [];
    const level = sections.length ? String(sections[0]) : null;

    const payload = {
      name: b.name, code: b.code, level,
      description: b.description || null,
      status: 'Active'
    };
    const { data, error } = await supabase.from('subjects').insert(payload).select().single();
    if (error) throw error;

    res.status(201).json({
      ok: true, message: 'Subject created',
      subject: { id: data.id, name: data.name, code: data.code, sections: data.level ? [String(data.level)] : [], description: data.description || null, status: data.status || 'Active', class_ids: [] }
    });
  } catch (err) { next(err); }
});

app.patch('/api/admin/subjects/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.name !== undefined) updates.name = b.name;
    if (b.code !== undefined) {
      const { data: dup } = await supabase.from('subjects').select('id').ilike('code', b.code).neq('id', req.params.id).maybeSingle();
      if (dup) throw badRequest('Subject code already exists');
      updates.code = b.code;
    }
    if (b.sections !== undefined) {
      const sections = Array.isArray(b.sections) ? b.sections : [];
      updates.level = sections.length ? String(sections[0]) : null;
    }
    if (b.description !== undefined) updates.description = b.description || null;
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');

    const { data, error } = await supabase.from('subjects').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Subject updated', subject: { id: data.id, name: data.name, code: data.code, sections: data.level ? [String(data.level)] : [], description: data.description || null, status: data.status || 'Active' } });
  } catch (err) { next(err); }
});

app.put('/api/admin/subjects/:id/classes', requireAdminAuth, async (req, res, next) => {
  try {
    const class_ids = Array.isArray(req.body?.class_ids) ? req.body.class_ids.map(String) : [];
    const { data: subject } = await supabase.from('subjects').select('id, name').eq('id', req.params.id).maybeSingle();
    if (!subject) throw notFound('Subject not found');

    try {
      await supabase.from('subject_classes').delete().eq('subject_id', req.params.id);
      if (class_ids.length > 0) {
        const rows = class_ids.map(cid => ({ subject_id: req.params.id, class_id: cid }));
        await supabase.from('subject_classes').insert(rows);
      }
    } catch (_) {}

    res.json({ ok: true, message: 'Subject classes updated', subject_id: req.params.id, class_ids });
  } catch (err) { next(err); }
});

app.post('/api/admin/subjects/:id/deactivate', requireAdminAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('subjects').update({ status: 'Inactive' }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json({ ok: true, message: 'Subject deactivated', subject: { id: data.id, name: data.name, status: data.status } });
  } catch (err) { next(err); }
});

// ============================================================
// ADMIN — PEOPLE DIRECTORY
// ============================================================
app.get('/api/admin/people', requireAdminAuth, async (req, res, next) => {
  try {
    const { data: users } = await supabase.from('users')
      .select('id, user_code, title, full_name, email, gender, dob, primary_phone, alt_phone, whatsapp, address, role, department, status, photo_url, created_at')
      .order('full_name');
    const admins  = (users || []).filter(u => normalizeRole(u.role) !== 'bursar');
    const bursars = (users || []).filter(u => normalizeRole(u.role) === 'bursar');

    const { data: staffRows } = await supabase.from('staff')
      .select('id, staff_id, title, full_name, email, gender, dob, primary_phone, department, role, section, form_class, status, photo_url, created_at')
      .order('full_name');

    const { data: assignments } = await supabase.from('staff_assignments')
      .select(`id, staff_id, class_id, subject, assignment_type, classes:class_id ( id, class_code, class_name, level, arm )`);

    const assignmentsByStaff = {};
    for (const a of assignments || []) {
      if (!assignmentsByStaff[a.staff_id]) assignmentsByStaff[a.staff_id] = [];
      assignmentsByStaff[a.staff_id].push({
        id: a.id, class_id: a.class_id, class_code: a.classes?.class_code || null,
        class_name: a.classes?.class_name || null, level: a.classes?.level || null,
        arm: a.classes?.arm || null, subject: a.subject || null,
        assignment_type: a.assignment_type || 'subject_teacher'
      });
    }

    const staffList = (staffRows || []).map(s => ({
      ...s, assignments: assignmentsByStaff[s.id] || [],
      is_form_teacher: !!s.form_class || (assignmentsByStaff[s.id] || []).some(a => a.assignment_type === 'form_teacher')
    }));

    const { data: parentRows } = await supabase.from('parents')
      .select('id, parent_id, title, full_name, email, gender, dob, relationship, occupation, address, primary_phone, alt_phone, whatsapp, preferred_contact, status, photo_url, created_at')
      .order('full_name');

    const { data: studentRows } = await supabase.from('students')
      .select('id, parent_id, full_name, admission_no, class, level, status')
      .order('full_name');

    const childrenByParent = {};
    for (const s of studentRows || []) {
      if (!childrenByParent[s.parent_id]) childrenByParent[s.parent_id] = [];
      childrenByParent[s.parent_id].push({ id: s.id, full_name: s.full_name, admission_no: s.admission_no, class: s.class, level: s.level, status: s.status });
    }

    const parentList = (parentRows || []).map(p => ({ ...p, children: childrenByParent[p.id] || [] }));

    res.json({
      admins, bursars, staff: staffList, parents: parentList,
      counts: { admins: admins.length, bursars: bursars.length, staff: staffList.length, parents: parentList.length }
    });
  } catch (err) { next(err); }
});

// ============================================================
// PARENT — endpoints
// ============================================================
app.get('/api/me', requireParentAuth, (req, res) => res.json(req.parent));

app.patch('/api/me', requireParentAuth, async (req, res, next) => {
  try {
    const allowed = ['title','full_name','gender','dob','relationship','occupation','address','primary_phone','alt_phone','whatsapp','preferred_contact','email'];
    const updates = {};
    for (const key of allowed) if (req.body[key] !== undefined) updates[key] = req.body[key];
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided for update');
    const { data, error } = await supabase.from('parents').update(updates).eq('id', req.parent.id).select().single();
    if (error) throw error;
    res.json(sanitizeParent(data));
  } catch (err) { next(err); }
});

app.get('/api/children', requireParentAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('students').select('*').eq('parent_id', req.parent.id).order('full_name', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/children/:studentId', requireParentAuth, async (req, res, next) => {
  try { res.json(await assertStudentOwnership(req.parent.id, req.params.studentId)); }
  catch (err) { next(err); }
});

app.get('/api/children/:studentId/academics', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { data: results, error } = await supabase.from('academic_results')
      .select(`id, session, term, ca_score, exam_score, total_score, grade, published, subject_id, subjects:subject_id ( id, name, class )`)
      .eq('student_id', req.params.studentId).eq('published', true)
      .order('session', { ascending: false }).order('term', { ascending: true });
    if (error) throw error;
    const grouped = {};
    for (const row of results || []) {
      const key = `${row.session}||${row.term}`;
      if (!grouped[key]) grouped[key] = { session: row.session, term: row.term, subjects: [], totalScore: 0, subjectCount: 0 };
      grouped[key].subjects.push({ subjectId: row.subject_id, subjectName: row.subjects?.name || 'Unknown Subject', ca: row.ca_score, exam: row.exam_score, total: row.total_score, grade: row.grade });
      grouped[key].totalScore += row.total_score || 0;
      grouped[key].subjectCount += 1;
    }
    res.json({ raw: results || [], grouped: Object.values(grouped).map(g => ({ ...g, average: g.subjectCount > 0 ? Math.round(g.totalScore / g.subjectCount) : 0 })) });
  } catch (err) { next(err); }
});

app.get('/api/children/:studentId/attendance', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { data: records, error } = await supabase.from('attendance').select('*').eq('student_id', req.params.studentId).order('date', { ascending: false }).limit(500);
    if (error) throw error;
    const safe = records || [];
    const summary = safe.reduce((acc, r) => {
      acc.total += 1;
      if (r.status === 'Present') acc.present += 1;
      else if (r.status === 'Absent') acc.absent += 1;
      else if (r.status === 'Late') acc.late += 1;
      else if (r.status === 'Excused') acc.excused += 1;
      return acc;
    }, { total: 0, present: 0, absent: 0, late: 0, excused: 0 });
    summary.rate = summary.total > 0 ? Math.round(((summary.present + summary.late * 0.5 + summary.excused * 0.8) / summary.total) * 100) : 0;
    res.json({ summary, records: safe });
  } catch (err) { next(err); }
});

app.get('/api/children/:studentId/timetable', requireParentAuth, async (req, res, next) => {
  try {
    const student = await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { data: cls } = await supabase.from('classes').select('id, class_code, class_name, level, arm').ilike('class_name', student.class || '').maybeSingle();
    if (!cls) return res.json({ class: null, timetable: [] });
    const { data: rows, error } = await supabase.from('timetable').select('id, day_of_week, start_time, end_time, subject, room').eq('class_id', cls.id).order('day_of_week').order('start_time');
    if (error) throw error;
    res.json({ class: cls, timetable: rows || [] });
  } catch (err) { next(err); }
});

app.get('/api/children/:studentId/fees', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { data: accounts, error } = await supabase.from('fee_accounts')
      .select(`*, fee_transactions ( id, reference, amount, method, status, paid_at )`)
      .eq('student_id', req.params.studentId)
      .order('session', { ascending: false }).order('term', { ascending: true });
    if (error) throw error;
    res.json((accounts || []).map(acc => {
      const totalPaid = (acc.fee_transactions || []).filter(t => t.status === 'Verified').reduce((sum, t) => sum + (t.amount || 0), 0);
      const outstanding = Math.max(0, (acc.total_fee || 0) - Math.max(acc.amount_paid || 0, totalPaid));
      return { ...acc, verified_paid: totalPaid, outstanding };
    }));
  } catch (err) { next(err); }
});

app.get('/api/children/:studentId/assignments', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { data, error } = await supabase.from('assignments').select('*').eq('student_id', req.params.studentId).order('due_date', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/announcements', requireParentAuth, async (req, res, next) => {
  try {
    const { data: children } = await supabase.from('students').select('class, level').eq('parent_id', req.parent.id);
    const audienceValues = buildAudienceFilter(children || []);
    const { data, error } = await supabase.from('announcements').select('*').in('audience', audienceValues).order('pinned', { ascending: false }).order('published_at', { ascending: false });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/events', requireParentAuth, async (req, res, next) => {
  try {
    const { data: children } = await supabase.from('students').select('class, level').eq('parent_id', req.parent.id);
    const audienceValues = buildAudienceFilter(children || []);
    const { data, error } = await supabase.from('school_events').select('*').in('audience', audienceValues).order('event_date', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/summary', requireParentAuth, async (req, res, next) => {
  try {
    const parent = req.parent;
    const { data: children, error } = await supabase.from('students').select('*').eq('parent_id', parent.id).order('full_name');
    if (error) throw error;
    const childList = children || [];
    const childIds = childList.map(c => c.id);
    let totalAssessed = 0, totalPaid = 0, outstanding = 0, pendingAssignments = 0, totalPresent = 0, totalAtt = 0;
    if (childIds.length > 0) {
      const { data: accounts } = await supabase.from('fee_accounts').select('total_fee, amount_paid').in('student_id', childIds);
      (accounts || []).forEach(a => {
        totalAssessed += a.total_fee || 0; totalPaid += a.amount_paid || 0;
        outstanding += Math.max(0, (a.total_fee || 0) - (a.amount_paid || 0));
      });
      const { data: asg } = await supabase.from('assignments').select('status').in('student_id', childIds);
      pendingAssignments = (asg || []).filter(a => a.status === 'Pending' || a.status === 'Overdue').length;
      const { data: att } = await supabase.from('attendance').select('status').in('student_id', childIds);
      (att || []).forEach(r => { totalAtt += 1; if (r.status === 'Present' || r.status === 'Late') totalPresent += 1; });
    }
    res.json({
      parent: { id: parent.id, parent_id: parent.parent_id, full_name: parent.full_name, title: parent.title, email: parent.email },
      children: childList,
      counts: { linked_students: childList.length, outstanding_fees: outstanding, pending_assignments: pendingAssignments, attendance_rate: totalAtt > 0 ? Math.round((totalPresent / totalAtt) * 100) : 0 },
      fees: { total_assessed: totalAssessed, total_paid: totalPaid, outstanding }
    });
  } catch (err) { next(err); }
});

// ============================================================
// STAFF — endpoints
// ============================================================
app.get('/api/staff/me', requireStaffAuth, (req, res) => res.json(req.staff));

app.patch('/api/staff/me', requireStaffAuth, async (req, res, next) => {
  try {
    const allowed = ['title','full_name','gender','dob','primary_phone','alt_phone','whatsapp','address'];
    const updates = {};
    for (const key of allowed) if (req.body[key] !== undefined) updates[key] = req.body[key];
    if (Object.keys(updates).length === 0) throw badRequest('No valid profile fields provided');
    updates.updated_at = new Date().toISOString();
    const table = req.staffSource === 'users' ? 'users' : 'staff';
    const { data, error } = await supabase.from(table).update(updates).eq('id', req.staff.id).select().single();
    if (error) throw error;
    res.json(table === 'users' ? sanitizeUser(data) : sanitizeStaff(data));
  } catch (err) { next(err); }
});

app.get('/api/staff/classes', requireStaffAuth, async (req, res, next) => {
  try {
    const { assignments, classCodes } = await getAssignedClassMeta(req.staff.id);
    const studentCountsByCode = {};
    if (classCodes.length > 0) {
      const { data: studentRows } = await supabase.from('students').select('class').in('class', classCodes);
      (studentRows || []).forEach(s => { if (s.class) studentCountsByCode[s.class] = (studentCountsByCode[s.class] || 0) + 1; });
    }
    res.json(assignments.map(a => {
      const code = a.classes?.class_code || '—';
      return {
        class_id: a.class_id, class_code: code, class_name: a.classes?.class_name || '—',
        level: a.classes?.level || '', arm: a.classes?.arm || '', subject: a.subject || null,
        student_count: code !== '—' ? (studentCountsByCode[code] || 0) : 0,
        is_form_class: a.assignment_type === 'form_teacher',
        assignment_type: a.assignment_type || 'subject_teacher'
      };
    }));
  } catch (err) { next(err); }
});

app.get('/api/staff/summary', requireStaffAuth, async (req, res, next) => {
  try {
    const staff = req.staff;
    const { assignments, classIds, classCodes } = await getAssignedClassMeta(staff.id);
    const subjects = [...new Set(assignments.map(a => a.subject).filter(Boolean))];
    let studentsCount = 0;
    if (classCodes.length > 0) {
      const { count } = await supabase.from('students').select('id', { count: 'exact', head: true }).in('class', classCodes);
      studentsCount = count || 0;
    }
    let pendingAssignments = 0, pendingResults = 0;
    if (classCodes.length > 0) {
      const { data: students } = await supabase.from('students').select('id').in('class', classCodes);
      const studentIds = (students || []).map(s => s.id);
      if (studentIds.length > 0) {
        const { count: asgCount } = await supabase.from('assignments').select('id', { count: 'exact', head: true }).in('student_id', studentIds).eq('status', 'Submitted');
        pendingAssignments = asgCount || 0;
        const { count: resCount } = await supabase.from('academic_results').select('id', { count: 'exact', head: true }).in('student_id', studentIds).eq('published', false);
        pendingResults = resCount || 0;
      }
    }
    const today = new Date();
    const dayName = today.toLocaleDateString('en-GB', { weekday: 'long' });
    let todaySchedule = [];
    if (classIds.length > 0) {
      const { data: lessons } = await supabase.from('timetable')
        .select(`id, start_time, end_time, room, subject, classes:class_id ( class_code, class_name )`)
        .in('class_id', classIds).eq('day_of_week', dayName).order('start_time', { ascending: true });
      todaySchedule = (lessons || []).map(l => ({
        time: l.start_time ? String(l.start_time).slice(0, 5) : '—', subject: l.subject || '—',
        class: l.classes?.class_code || '—', room: l.room || ''
      }));
    }
    const responsibilities = [];
    const formClass = staff.form_class || null;
    if (formClass) {
      const todayISOStr = todayISO();
      const { data: classStudents } = await supabase.from('students').select('id').eq('class', formClass);
      const ids = (classStudents || []).map(s => s.id);
      let attendanceDone = false;
      if (ids.length > 0) {
        const { count } = await supabase.from('attendance').select('id', { count: 'exact', head: true }).in('student_id', ids).eq('date', todayISOStr);
        attendanceDone = (count || 0) > 0;
      }
      responsibilities.push({ title: 'Form Teacher', description: `${formClass} Attendance`, done: attendanceDone, link: 'Record Attendance' });
      responsibilities.push({ title: 'Student Records', description: `${formClass} · ${studentsCount} students`, done: true, link: 'View Class' });
      responsibilities.push({ title: 'General Class Remarks', description: 'Monthly remarks for form class', done: false, link: 'Manage' });
    }
    const { data: announcements } = await supabase.from('announcements').select('title, category, sender, published_at').in('audience', ['all', 'staff']).order('published_at', { ascending: false }).limit(3);
    res.json({
      staff: { id: staff.id, staff_id: staff.staff_id || staff.user_code || null, full_name: staff.full_name, email: staff.email, department: staff.department || null, permissions: staff.permissions || [] },
      section: staff.section || 'School', role: staff.role || 'Teacher', form_class: formClass,
      classes_count: classIds.length, subjects_count: subjects.length, students_count: studentsCount,
      assignments_count: pendingAssignments, pending_results: pendingResults, today_schedule: todaySchedule, responsibilities,
      announcements: (announcements || []).map(a => ({ title: a.title, category: a.category, sender: a.sender, when: a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '' }))
    });
  } catch (err) { next(err); }
});

app.get('/api/staff/students', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);
    const requestedClass = req.query?.class ? String(req.query.class).trim() : null;
    const targetCodes = requestedClass ? classCodes.filter(c => c.toLowerCase() === requestedClass.toLowerCase()) : classCodes;
    if (targetCodes.length === 0) return res.json([]);
    const { data, error } = await supabase.from('students').select('*').in('class', targetCodes).order('full_name', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/staff/students/:id', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student, error } = await supabase.from('students').select('*').eq('id', req.params.id).maybeSingle();
    if (error) throw error;
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    res.json(student);
  } catch (err) { next(err); }
});

app.get('/api/staff/students/:id/attendance', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, class').eq('id', req.params.id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    const { data, error } = await supabase.from('attendance').select('*').eq('student_id', req.params.id).order('date', { ascending: false }).limit(500);
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/staff/students/:id/academics', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, class').eq('id', req.params.id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    const { data, error } = await supabase.from('academic_results')
      .select(`id, session, term, ca_score, exam_score, total_score, grade, published, subject_id, subjects:subject_id ( id, name, class )`)
      .eq('student_id', req.params.id).order('session', { ascending: false }).order('term', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/staff/students/:id/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, class').eq('id', req.params.id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    const { data, error } = await supabase.from('assignments').select('*').eq('student_id', req.params.id).order('due_date', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/staff/classes/:classId/students', requireStaffAuth, async (req, res, next) => {
  try {
    const cls = await assertStaffOwnsClass(req.staff.id, req.params.classId);
    const { data: students, error: sErr } = await supabase.from('students').select('*').eq('class', cls.class_code).order('full_name', { ascending: true });
    if (sErr) throw sErr;
    const dateFilter = req.query?.date ? String(req.query.date).trim() : null;
    if (dateFilter && !isValidDateString(dateFilter)) throw badRequest('date must be YYYY-MM-DD');
    const studentIds = (students || []).map(s => s.id);
    let attendanceRecords = [];
    if (studentIds.length > 0) {
      let q = supabase.from('attendance').select('*').in('student_id', studentIds).order('date', { ascending: false });
      if (dateFilter) q = q.eq('date', dateFilter);
      const { data: attRows, error: aErr } = await q.limit(500);
      if (aErr) throw aErr;
      attendanceRecords = attRows || [];
    }
    res.json({ class: cls, students: students || [], attendance: attendanceRecords });
  } catch (err) { next(err); }
});

async function upsertAttendanceRecords(records, date, noteDefault) {
  for (const r of records) {
    if (!r.student_id) continue;
    const noteText = r.note || r.remark || noteDefault;
    const { data: existing } = await supabase.from('attendance').select('id').eq('student_id', r.student_id).eq('date', date).maybeSingle();
    if (existing?.id) {
      await supabase.from('attendance').update({ status: r.status || 'Present', arrival_time: r.arrival_time || null, note: noteText }).eq('id', existing.id);
    } else {
      await supabase.from('attendance').insert({ student_id: r.student_id, date, status: r.status || 'Present', arrival_time: r.arrival_time || null, note: noteText });
    }
  }
}

app.post('/api/staff/classes/:classId/attendance/draft', requireStaffAuth, async (req, res, next) => {
  try {
    await assertStaffOwnsClass(req.staff.id, req.params.classId);
    const date = req.body?.date || todayISO();
    if (!isValidDateString(date)) throw badRequest('date must be YYYY-MM-DD');
    const records = Array.isArray(req.body?.records) ? req.body.records : [];
    await upsertAttendanceRecords(records, date, 'Draft');
    res.json({ ok: true, mode: 'draft', date, count: records.length });
  } catch (err) { next(err); }
});

app.post('/api/staff/classes/:classId/attendance/submit', requireStaffAuth, async (req, res, next) => {
  try {
    await assertStaffOwnsClass(req.staff.id, req.params.classId);
    const date = req.body?.date || todayISO();
    if (!isValidDateString(date)) throw badRequest('date must be YYYY-MM-DD');
    const records = Array.isArray(req.body?.records) ? req.body.records : [];
    await upsertAttendanceRecords(records, date, `Submitted by ${req.staff.full_name}`);
    res.json({ ok: true, mode: 'submitted', date, count: records.length });
  } catch (err) { next(err); }
});

app.get('/api/staff/attendance/history', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);
    const { data: students } = await supabase.from('students').select('id, full_name, admission_no, class').in('class', classCodes);
    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);
    const { data: rows } = await supabase.from('attendance').select('*').in('student_id', studentIds).order('date', { ascending: false }).limit(300);
    res.json((rows || []).map(r => ({
      ...r, student_name: studentMap[r.student_id]?.full_name || 'Student',
      admission_no: studentMap[r.student_id]?.admission_no || '', class: studentMap[r.student_id]?.class || ''
    })));
  } catch (err) { next(err); }
});

app.get('/api/staff/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);
    const { data: students } = await supabase.from('students').select('id, full_name, admission_no, class').in('class', classCodes);
    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);
    const { data: rows, error } = await supabase.from('assignments').select('*').in('student_id', studentIds).neq('status', 'archived').order('created_at', { ascending: false });
    if (error) throw error;
    res.json((rows || []).map(r => ({
      ...r, student_name: studentMap[r.student_id]?.full_name || null,
      class_code: studentMap[r.student_id]?.class || null
    })));
  } catch (err) { next(err); }
});

app.post('/api/staff/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const targetClassCode = body.class_code || body.class || null;
    if (targetClassCode) await assertStaffOwnsClass(req.staff.id, targetClassCode);
    let studentIds = [];
    if (body.student_id) {
      const { classCodes } = await getAssignedClassMeta(req.staff.id);
      const { data: student } = await supabase.from('students').select('id, class').eq('id', body.student_id).maybeSingle();
      if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
      studentIds = [body.student_id];
    } else if (targetClassCode) {
      const { data: classStudents } = await supabase.from('students').select('id').ilike('class', String(targetClassCode).trim());
      studentIds = (classStudents || []).map(s => s.id);
    }
    if (studentIds.length === 0) throw badRequest('Target student_id or class with students is required');
    if (!body.title) throw badRequest('title is required');
    const inserts = studentIds.map(sid => ({
      student_id: sid, title: body.title, subject: body.subject || req.staff.department || 'General',
      teacher: req.staff.full_name, assigned_date: body.assigned_date || todayISO(),
      due_date: body.due_date || new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10),
      instructions: body.instructions || null, status: body.status || 'Pending', feedback: null, score: null
    }));
    const { data, error } = await supabase.from('assignments').insert(inserts).select();
    if (error) throw error;
    res.status(201).json(data.length === 1 ? data[0] : data);
  } catch (err) { next(err); }
});

app.get('/api/staff/assignments/:id/submissions', requireStaffAuth, async (req, res, next) => {
  try {
    const { data: assignment, error } = await supabase.from('assignments').select('*').eq('id', req.params.id).maybeSingle();
    if (error) throw error;
    if (!assignment) throw notFound('Assignment not found');
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, full_name, admission_no, class').eq('id', assignment.student_id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Assignment not found in your assigned classes');
    const studentsList = [{
      id: student.id, full_name: student.full_name, admission_no: student.admission_no, class: student.class,
      submission_status: assignment.status || 'Pending', score: assignment.score || null, feedback: assignment.feedback || null
    }];
    res.json({
      assignment, students: studentsList,
      stats: { submitted: studentsList.filter(s => s.submission_status === 'Submitted').length, reviewed: studentsList.filter(s => s.submission_status === 'Reviewed').length, pending: studentsList.filter(s => s.submission_status === 'Pending' || s.submission_status === 'Overdue').length }
    });
  } catch (err) { next(err); }
});

app.post('/api/staff/assignments/:id/submissions/:studentId/review', requireStaffAuth, async (req, res, next) => {
  try {
    const { score, feedback } = req.body || {};
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, class').eq('id', req.params.studentId).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    const { data, error } = await supabase.from('assignments').update({
      status: 'Reviewed', score: score !== undefined && score !== null ? String(score) : null,
      feedback: feedback || `Reviewed by ${req.staff.full_name}`
    }).eq('id', req.params.id).eq('student_id', req.params.studentId).select().maybeSingle();
    if (error) throw error;
    if (!data) throw notFound('Assignment submission not found');
    res.json({ ok: true, assignment: data });
  } catch (err) { next(err); }
});

app.get('/api/staff/results', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);
    const { data: students } = await supabase.from('students').select('id, full_name, admission_no, class').in('class', classCodes);
    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);
    let query = supabase.from('academic_results')
      .select(`id, session, term, ca_score, exam_score, total_score, grade, published, subject_id, student_id, created_at, subjects:subject_id ( id, name, class )`)
      .in('student_id', studentIds).order('session', { ascending: false }).order('term', { ascending: true });
    if (req.query.session) query = query.eq('session', req.query.session);
    if (req.query.term) query = query.eq('term', req.query.term);
    if (req.query.published !== undefined) query = query.eq('published', req.query.published === 'true');
    if (req.query.student_id) query = query.eq('student_id', req.query.student_id);
    const { data, error } = await query.limit(1000);
    if (error) throw error;
    res.json((data || []).map(r => ({
      ...r, student_name: studentMap[r.student_id]?.full_name || null,
      admission_no: studentMap[r.student_id]?.admission_no || null,
      class_code: studentMap[r.student_id]?.class || null
    })));
  } catch (err) { next(err); }
});

app.post('/api/staff/results', requireStaffAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    for (const f of ['student_id','subject_id','session','term']) if (!body[f]) throw badRequest(`${f} is required`);
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase.from('students').select('id, class').eq('id', body.student_id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Student not found in your assigned classes');
    const ca = body.ca_score != null ? Number(body.ca_score) : null;
    const exam = body.exam_score != null ? Number(body.exam_score) : null;
    const total = body.total_score != null ? Number(body.total_score) : (ca != null && exam != null ? ca + exam : null);
    const { data: existing } = await supabase.from('academic_results').select('id')
      .eq('student_id', body.student_id).eq('subject_id', body.subject_id)
      .eq('session', body.session).eq('term', body.term).maybeSingle();
    let result;
    if (existing?.id) {
      const { data, error } = await supabase.from('academic_results').update({
        ca_score: ca, exam_score: exam, total_score: total, grade: body.grade || null, published: body.published === true
      }).eq('id', existing.id).select().single();
      if (error) throw error;
      result = data;
    } else {
      const { data, error } = await supabase.from('academic_results').insert({
        student_id: body.student_id, subject_id: body.subject_id, session: body.session, term: body.term,
        ca_score: ca, exam_score: exam, total_score: total, grade: body.grade || null, published: body.published === true
      }).select().single();
      if (error) throw error;
      result = data;
    }
    res.status(existing ? 200 : 201).json(result);
  } catch (err) { next(err); }
});

app.patch('/api/staff/results/:id/publish', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: row } = await supabase.from('academic_results').select('id, student_id').eq('id', req.params.id).maybeSingle();
    if (!row) throw notFound('Result not found');
    const { data: student } = await supabase.from('students').select('class').eq('id', row.student_id).maybeSingle();
    if (!student || !classCodes.includes(student.class)) throw notFound('Result not found in your assigned classes');
    const publish = req.body?.published !== false;
    const { data, error } = await supabase.from('academic_results').update({ published: publish }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(data);
  } catch (err) { next(err); }
});

app.get('/api/staff/timetable', requireStaffAuth, async (req, res, next) => {
  try {
    const { classIds } = await getAssignedClassMeta(req.staff.id);
    if (classIds.length === 0) return res.json([]);
    let query = supabase.from('timetable')
      .select(`id, day_of_week, start_time, end_time, subject, room, classes:class_id ( id, class_code, class_name, level, arm )`)
      .in('class_id', classIds).order('day_of_week').order('start_time');
    if (req.query.day) query = query.eq('day_of_week', req.query.day);
    const { data, error } = await query;
    if (error) throw error;
    res.json(data || []);
  } catch (err) { next(err); }
});

app.get('/api/staff/classes/:classId/timetable', requireStaffAuth, async (req, res, next) => {
  try {
    const cls = await assertStaffOwnsClass(req.staff.id, req.params.classId);
    const { data, error } = await supabase.from('timetable').select('*').eq('class_id', cls.id).order('day_of_week').order('start_time');
    if (error) throw error;
    res.json({ class: cls, timetable: data || [] });
  } catch (err) { next(err); }
});

// ============================================================
// BURSARY PORTAL
// ============================================================

function normalizePaymentStatus(status) {
  const s = String(status || '').trim().toLowerCase();
  if (['paid', 'success', 'successful', 'verified', 'completed'].includes(s)) return 'successful';
  if (['pending', 'processing', 'awaiting', 'awaiting_verification'].includes(s)) return 'pending';
  if (['failed', 'rejected', 'declined', 'cancelled', 'canceled'].includes(s)) return 'rejected';
  return s || 'pending';
}

function shapePayment(row) {
  if (!row) return null;
  return {
    id: row.id,
    student_id: row.student_id || null,
    student_name: row.student_name || 'Unknown',
    class_name: row.class_name || null,
    reference: row.reference || row.id,
    category_name: row.category_name || 'School Fees',
    fee_category_id: row.fee_category_id || null,
    amount: Number(row.amount) || 0,
    status: normalizePaymentStatus(row.status),
    method: row.method || null,
    note: row.note || null,
    session: row.session || null,
    term: row.term || null,
    receipt_url: row.receipt_url || null,
    rejection_reason: row.rejection_reason || null,
    recorded_by: row.recorded_by || null,
    verified_by: row.verified_by || null,
    verified_at: row.verified_at || null,
    rejected_by: row.rejected_by || null,
    rejected_at: row.rejected_at || null,
    created_at: row.created_at || null,
    updated_at: row.updated_at || null,
    paid_at: row.verified_at || row.created_at || null
  };
}

async function getCurrentSessionName() {
  const { data } = await supabase
    .from('sessions')
    .select('name, term, current')
    .eq('current', true)
    .maybeSingle();
  if (data) return { session: data.name, term: data.term || null };
  const { data: latest } = await supabase
    .from('sessions')
    .select('name, term')
    .order('name', { ascending: false })
    .limit(1)
    .maybeSingle();
  return { session: latest?.name || null, term: latest?.term || null };
}

function actorLabel(req) {
  return req.staff?.full_name || req.staff?.email || req.staff?.id || 'Bursar';
}

// ────────────────────────────────────────────────────────────
// 1. DASHBOARD
// ────────────────────────────────────────────────────────────
app.get('/api/bursar/dashboard', requireBursaryAuth, async (req, res, next) => {
  try {
    const current = await getCurrentSessionName();

    const { data: payRows, error: payErr } = await supabase
      .from('payments')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(1000);
    if (payErr) throw payErr;

    const all = (payRows || []).map(shapePayment);
    const successful = all.filter(t => t.status === 'successful');
    const totalCollected = successful.reduce((s, t) => s + (Number(t.amount) || 0), 0);

    let outstanding = 0;
    try {
      const { data: accounts } = await supabase
        .from('fee_accounts')
        .select('total_fee, amount_paid');
      outstanding = (accounts || []).reduce(
        (s, a) => s + Math.max(0, (Number(a.total_fee) || 0) - (Number(a.amount_paid) || 0)),
        0
      );
    } catch (_) {}

    // Collection by section (Nursery / Primary / Secondary)
    const sectionBuckets = {
      Nursery: { collected_amount: 0 },
      Primary: { collected_amount: 0 },
      Secondary: { collected_amount: 0 }
    };
    for (const t of successful) {
      const cls = String(t.class_name || '').toLowerCase();
      let sec = 'Secondary';
      if (cls.includes('nur') || cls.includes('pre')) sec = 'Nursery';
      else if (cls.includes('pri') || cls.includes('basic') || cls.includes('pry')) sec = 'Primary';
      sectionBuckets[sec].collected_amount += Number(t.amount) || 0;
    }
    const fee_collection = Object.entries(sectionBuckets).map(([name, b]) => ({
      name,
      collected_amount: b.collected_amount,
      collected_percent: totalCollected > 0
        ? Math.round((b.collected_amount / totalCollected) * 1000) / 10
        : 0
    }));

    const collection_rate = (totalCollected + outstanding) > 0
      ? Math.round((totalCollected / (totalCollected + outstanding)) * 1000) / 10
      : 0;

    res.json({
      summary: {
        total_collected: totalCollected,
        outstanding_fees: outstanding,
        payments_received: successful.length,
        collection_rate
      },
      fee_collection,
      recent_transactions: all.slice(0, 10),
      session: current.session,
      term: current.term
    });
  } catch (err) {
    next(err);
  }
});

// ────────────────────────────────────────────────────────────
// 2. FEES & PAYMENTS
// ────────────────────────────────────────────────────────────
app.get('/api/bursar/fees-payments', requireBursaryAuth, async (req, res, next) => {
  try {
    const statusFilter = req.query.status ? String(req.query.status).trim().toLowerCase() : '';
    const sessionFilter = req.query.session ? String(req.query.session).trim() : '';
    const q = req.query.q ? String(req.query.q).trim().toLowerCase() : '';
    const current = await getCurrentSessionName();

    let query = supabase.from('payments').select('*').order('created_at', { ascending: false }).limit(500);
    if (sessionFilter) query = query.eq('session', sessionFilter);

    const { data: payRows, error } = await query;
    if (error) throw error;

    let transactions = (payRows || []).map(shapePayment);
    const all = [...transactions];

    if (statusFilter && statusFilter !== 'all') {
      transactions = transactions.filter(t => t.status === statusFilter);
    }
    if (q) {
      transactions = transactions.filter(t => {
        const hay = `${t.student_name || ''} ${t.reference || ''} ${t.class_name || ''} ${t.category_name || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    const successful = all.filter(t => t.status === 'successful');
    const pending = all.filter(t => t.status === 'pending');
    const totalCollected = successful.reduce((s, t) => s + (Number(t.amount) || 0), 0);

    let outstanding = 0;
    try {
      const { data: accounts } = await supabase.from('fee_accounts').select('total_fee, amount_paid');
      outstanding = (accounts || []).reduce(
        (s, a) => s + Math.max(0, (Number(a.total_fee) || 0) - (Number(a.amount_paid) || 0)),
        0
      );
    } catch (_) {}

    // Fee structures list (prefer real table; fallback to fee_accounts groups)
    let fee_structures = [];
    try {
      const { data: fsRows, error: fsErr } = await supabase
        .from('fee_structures')
        .select('id, session, term, total_amount, allow_part_payment, payment_deadline, created_at')
        .order('created_at', { ascending: false })
        .limit(50);
      if (fsErr) throw fsErr;

      for (const fs of fsRows || []) {
        let class_ids = [];
        let class_names = [];
        let items_summary = '';
        try {
          const { data: links } = await supabase
            .from('fee_structure_classes')
            .select('class_id, classes:class_id ( class_name, class_code )')
            .eq('fee_structure_id', fs.id);
          class_ids = (links || []).map(l => l.class_id);
          class_names = (links || []).map(l => l.classes?.class_name || l.classes?.class_code).filter(Boolean);
        } catch (_) {}
        try {
          const { data: items } = await supabase
            .from('fee_structure_items')
            .select('name')
            .eq('fee_structure_id', fs.id);
          items_summary = (items || []).map(i => i.name).join(', ');
        } catch (_) {}

        fee_structures.push({
          id: fs.id,
          session: fs.session,
          term: fs.term,
          total_amount: Number(fs.total_amount) || 0,
          allow_part_payment: !!fs.allow_part_payment,
          payment_deadline: fs.payment_deadline,
          class_ids,
          class_names,
          class_name: class_names[0] || null,
          section: null,
          items_summary,
          created_at: fs.created_at
        });
      }
    } catch (_) {
      // Fallback: group fee_accounts
      try {
        const { data: accounts } = await supabase
          .from('fee_accounts')
          .select('session, term, total_fee, amount_paid, breakdown, created_at')
          .order('created_at', { ascending: false })
          .limit(2000);
        const groups = new Map();
        for (const a of accounts || []) {
          const key = `${a.session || ''}||${a.term || ''}`;
          if (!groups.has(key)) {
            groups.set(key, {
              id: key,
              session: a.session,
              term: a.term,
              total_amount: 0,
              allow_part_payment: true,
              payment_deadline: null,
              class_ids: [],
              class_names: [],
              class_name: null,
              items_summary: '',
              created_at: a.created_at
            });
          }
          const g = groups.get(key);
          g.total_amount += Number(a.total_fee) || 0;
          if (!g.items_summary && Array.isArray(a.breakdown)) {
            g.items_summary = a.breakdown.map(i => i.name).filter(Boolean).join(', ');
          }
        }
        fee_structures = [...groups.values()];
      } catch (__) {}
    }

    const sessions = [...new Set([
      ...fee_structures.map(s => s.session).filter(Boolean),
      ...all.map(t => t.session).filter(Boolean),
      current.session
    ].filter(Boolean))].sort().reverse();

    res.json({
      summary: {
        total_collected: totalCollected,
        outstanding_fees: outstanding,
        successful_payments: successful.length,
        pending_verification: pending.length
      },
      // aliases for different frontends
      stats: {
        total_collected: totalCollected,
        outstanding,
        pending_count: pending.length,
        successful_count: successful.length
      },
      transactions,
      fee_structures,
      structures: fee_structures,
      session: current.session,
      term: current.term,
      sessions,
      filters: { status: statusFilter || 'all', session: sessionFilter || '', q: q || '' }
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/fees-payments/export', requireBursaryAuth, async (req, res, next) => {
  try {
    const statusFilter = req.query.status ? String(req.query.status).trim().toLowerCase() : '';
    const sessionFilter = req.query.session ? String(req.query.session).trim() : '';
    const q = req.query.q ? String(req.query.q).trim().toLowerCase() : '';

    let query = supabase.from('payments').select('*').order('created_at', { ascending: false }).limit(2000);
    if (sessionFilter) query = query.eq('session', sessionFilter);
    const { data, error } = await query;
    if (error) throw error;

    let rows = (data || []).map(shapePayment);
    if (statusFilter && statusFilter !== 'all') rows = rows.filter(t => t.status === statusFilter);
    if (q) {
      rows = rows.filter(t => {
        const hay = `${t.student_name || ''} ${t.reference || ''} ${t.class_name || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    const header = ['Date', 'Student', 'Class', 'Reference', 'Category', 'Amount', 'Status', 'Method', 'Session', 'Term'];
    const lines = [header.join(',')];
    for (const t of rows) {
      const cells = [
        t.created_at || '', t.student_name || '', t.class_name || '', t.reference || '',
        t.category_name || '', Number(t.amount) || 0, t.status || '', t.method || '',
        t.session || '', t.term || ''
      ].map(v => `"${String(v).replace(/"/g, '""')}"`);
      lines.push(cells.join(','));
    }
    const dataUrl = `data:text/csv;charset=utf-8,${encodeURIComponent(lines.join('\n'))}`;
    res.json({ ok: true, count: rows.length, download_url: dataUrl, url: dataUrl });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/payments/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase.from('payments').select('*').eq('id', req.params.id).maybeSingle();
    if (error) throw error;
    if (!data) throw notFound('Payment not found');
    res.json(shapePayment(data));
  } catch (err) {
    next(err);
  }
});

app.post('/api/bursar/payments/:id/verify', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: row, error: findErr } = await supabase.from('payments').select('*').eq('id', req.params.id).maybeSingle();
    if (findErr) throw findErr;
    if (!row) throw notFound('Payment not found');

    const status = normalizePaymentStatus(row.status);
    if (status === 'successful') {
      return res.json({ ok: true, message: 'Payment already verified', payment: shapePayment(row) });
    }
    if (status === 'rejected') throw badRequest('Rejected payments cannot be verified');

    const { data, error } = await supabase
      .from('payments')
      .update({
        status: 'successful',
        verified_by: actorLabel(req),
        verified_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      })
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;

    // Sync fee_accounts.amount_paid
    try {
      if (data.student_id && data.session && data.term) {
        const amount = Number(data.amount) || 0;
        const { data: acc } = await supabase
          .from('fee_accounts')
          .select('id, amount_paid')
          .eq('student_id', data.student_id)
          .eq('session', data.session)
          .eq('term', data.term)
          .maybeSingle();
        if (acc?.id) {
          await supabase
            .from('fee_accounts')
            .update({ amount_paid: (Number(acc.amount_paid) || 0) + amount })
            .eq('id', acc.id);
        }
      }
    } catch (e) {
      console.warn('[bursar] fee_accounts sync:', e.message);
    }

    res.json({ ok: true, message: 'Payment verified successfully', payment: shapePayment(data) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/bursar/payments/:id/reject', requireBursaryAuth, async (req, res, next) => {
  try {
    const reason = String(req.body?.reason || '').trim();
    if (!reason) throw badRequest('Rejection reason is required');

    const { data: row, error: findErr } = await supabase.from('payments').select('*').eq('id', req.params.id).maybeSingle();
    if (findErr) throw findErr;
    if (!row) throw notFound('Payment not found');

    const status = normalizePaymentStatus(row.status);
    if (status === 'successful') throw badRequest('Verified payments cannot be rejected');
    if (status === 'rejected') {
      return res.json({ ok: true, message: 'Payment already rejected', payment: shapePayment(row) });
    }

    const { data, error } = await supabase
      .from('payments')
      .update({
        status: 'rejected',
        rejection_reason: reason,
        rejected_by: actorLabel(req),
        rejected_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      })
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;

    res.json({ ok: true, message: 'Payment rejected', payment: shapePayment(data) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/payments/:id/receipt', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: row } = await supabase
      .from('payments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!row) throw notFound('Payment not found');
    if (String(row.status || '').toLowerCase() !== 'successful') {
      throw badRequest('Receipts can only be issued for verified payments');
    }

    let url = row.receipt_url || null;
    if (!url) {
      const { data: rec } = await supabase
        .from('receipts')
        .select('*')
        .eq('payment_id', row.id)
        .order('created_at', { ascending: false })
        .limit(1)
        .maybeSingle();
      if (rec?.url) url = rec.url;
    }

    if (!url) {
      const ref = row.reference || row.id;
      const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>RECEIPT ${ref}</title>
<style>body{font-family:system-ui;padding:2rem;color:#142B4A}
h1{margin:0 0 .5rem}.muted{color:#6B7C93}
table{margin-top:1.5rem;border-collapse:collapse;width:100%}
td,th{padding:.4rem .6rem;border-bottom:1px solid #E2E8F0;text-align:left}</style></head><body>
<h1>Saint Academy — RECEIPT</h1>
<p class="muted">Ref: ${ref}</p>
<table>
<tr><th>Student</th><td>${row.student_name || '—'}</td></tr>
<tr><th>Class</th><td>${row.class_name || '—'}</td></tr>
<tr><th>Amount</th><td>₦${Number(row.amount || 0).toLocaleString()}</td></tr>
<tr><th>Method</th><td>${row.method || '—'}</td></tr>
<tr><th>Date</th><td>${(row.verified_at || row.created_at || '').toString().slice(0, 10)}</td></tr>
</table>
</body></html>`;
      url = 'data:text/html;charset=utf-8,' + encodeURIComponent(html);
    }

    res.json({ receipt_url: url, url });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// BURSARY — CLASSES (for fee structure assignment)
// ============================================================
app.get('/api/bursar/classes', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: classRows, error } = await supabase
      .from('classes')
      .select('id, class_code, class_name, level, arm, status')
      .order('level')
      .order('class_name');
    if (error) throw error;

    const items = (classRows || [])
      .filter(c => !c.status || String(c.status).toLowerCase() === 'active')
      .map(c => ({
        id: c.id,
        name: c.class_name || c.class_code || 'Class',
        code: c.class_code || null,
        section: levelToSection(c.level),   // 'nursery' | 'primary' | 'secondary' | 'other'
        level: c.level || null
      }));

    res.json({ items });
  } catch (err) { next(err); }
});

app.get('/api/bursar/fee-structures', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: fsRows, error } = await supabase
      .from('fee_structures')
      .select('*')
      .order('created_at', { ascending: false });
    if (error) throw error;

    const items = [];
    for (const fs of fsRows || []) {
      let class_ids = [];
      let class_names = [];
      let items_summary = '';
      let section = null;

      const { data: links } = await supabase
        .from('fee_structure_classes')
        .select('class_id, classes:class_id ( class_name, class_code, level )')
        .eq('fee_structure_id', fs.id);
      class_ids = (links || []).map(l => l.class_id);
      class_names = (links || []).map(l => l.classes?.class_name || l.classes?.class_code).filter(Boolean);
      if (links?.[0]?.classes?.level) {
        const s = levelToSection(links[0].classes.level);
        section = s === 'nursery' ? 'Nursery' : s === 'primary' ? 'Primary' : s === 'secondary' ? 'Secondary' : null;
      }

      const { data: fsItems } = await supabase
        .from('fee_structure_items')
        .select('name, amount')
        .eq('fee_structure_id', fs.id);
      items_summary = (fsItems || []).map(i => i.name).join(', ');

      items.push({
        id: fs.id,
        session: fs.session,
        term: fs.term,
        total_amount: Number(fs.total_amount) || 0,
        allow_part_payment: !!fs.allow_part_payment,
        payment_deadline: fs.payment_deadline || null,
        section,
        class_ids,
        class_names,
        class_name: class_names[0] || null,
        items_summary,
        items: fsItems || [],
        created_at: fs.created_at
      });
    }

    res.json({ items, fee_structures: items });
  } catch (err) {
    // Table may not exist yet
    if (String(err.message || '').includes('fee_structures')) {
      return res.json({ items: [], fee_structures: [] });
    }
    next(err);
  }
});

app.post('/api/bursar/fee-structures', requireBursaryAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const session = String(body.session || '').trim();
    const term = String(body.term || '').trim();
    const allowPart = body.allow_part_payment === true || body.allow_part_payment === 'Yes';
    const deadline = body.payment_deadline || null;
    const classIds = Array.isArray(body.class_ids) ? body.class_ids.filter(Boolean) : [];
    const items = Array.isArray(body.items) ? body.items : [];

    if (!session) throw badRequest('session is required');
    if (!term) throw badRequest('term is required');
    if (classIds.length === 0) throw badRequest('Select at least one class');
    if (items.length === 0) throw badRequest('Add at least one fee item');
    if (items.some(it => !String(it.name || '').trim())) throw badRequest('All fee items must have a name');
    if (items.some(it => Number(it.amount) < 0)) throw badRequest('Fee amounts cannot be negative');

    const cleanItems = items.map(it => ({
      name: String(it.name).trim(),
      amount: Math.round(Number(it.amount) || 0)
    }));
    const totalAmount = cleanItems.reduce((s, it) => s + it.amount, 0);

    // Prefer dedicated fee_structures tables; fall back to fee_accounts only
    let structure = null;
    try {
      const { data, error } = await supabase
        .from('fee_structures')
        .insert({
          session,
          term,
          total_amount: totalAmount,
          allow_part_payment: allowPart,
          payment_deadline: deadline,
          created_by: actorLabel(req)
        })
        .select()
        .single();
      if (error) throw error;
      structure = data;

      await supabase.from('fee_structure_items').insert(
        cleanItems.map(it => ({ fee_structure_id: structure.id, name: it.name, amount: it.amount }))
      );
      await supabase.from('fee_structure_classes').insert(
        classIds.map(cid => ({ fee_structure_id: structure.id, class_id: cid }))
      );
    } catch (e) {
      console.warn('[bursar] fee_structures tables unavailable, using fee_accounts only:', e.message);
    }

    // Always apply to student fee_accounts
    const { data: classRows, error: classErr } = await supabase
      .from('classes')
      .select('id, class_code, class_name')
      .in('id', classIds);
    if (classErr) throw classErr;
    if (!classRows?.length) throw badRequest('No valid classes selected');

    const classCodes = classRows.map(c => c.class_code).filter(Boolean);
    const { data: studentRows, error: studErr } = await supabase
      .from('students')
      .select('id, full_name, class, status')
      .in('class', classCodes);
    if (studErr) throw studErr;

    const students = (studentRows || []).filter(
      s => !s.status || String(s.status).toLowerCase() === 'active'
    );

    let upserted = 0;
    for (const st of students) {
      const { data: existing } = await supabase
        .from('fee_accounts')
        .select('id')
        .eq('student_id', st.id)
        .eq('session', session)
        .eq('term', term)
        .maybeSingle();

      if (existing?.id) {
        await supabase.from('fee_accounts').update({
          total_fee: totalAmount,
          breakdown: cleanItems
        }).eq('id', existing.id);
      } else {
        await supabase.from('fee_accounts').insert({
          student_id: st.id,
          session,
          term,
          total_fee: totalAmount,
          amount_paid: 0,
          breakdown: cleanItems
        });
      }
      upserted += 1;
    }

    res.status(201).json({
      ok: true,
      message: `Fee structure saved and applied to ${upserted} student(s)`,
      fee_structure: {
        id: structure?.id || null,
        session,
        term,
        total_amount: totalAmount,
        class_count: classRows.length,
        item_count: cleanItems.length,
        student_count: upserted
      }
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/fee-structures/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: fs, error } = await supabase
      .from('fee_structures')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (error) throw error;
    if (!fs) throw notFound('Fee structure not found');

    const { data: links } = await supabase
      .from('fee_structure_classes')
      .select('class_id, classes:class_id ( id, class_name, class_code, level )')
      .eq('fee_structure_id', fs.id);
    const { data: fsItems } = await supabase
      .from('fee_structure_items')
      .select('id, name, amount')
      .eq('fee_structure_id', fs.id);

    res.json({
      ...fs,
      total_amount: Number(fs.total_amount) || 0,
      class_ids: (links || []).map(l => l.class_id),
      classes: (links || []).map(l => l.classes).filter(Boolean),
      items: fsItems || []
    });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/bursar/fee-structures/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const updates = {};
    if (body.session !== undefined) updates.session = String(body.session).trim();
    if (body.term !== undefined) updates.term = String(body.term).trim();
    if (body.allow_part_payment !== undefined) {
      updates.allow_part_payment = body.allow_part_payment === true || body.allow_part_payment === 'Yes';
    }
    if (body.payment_deadline !== undefined) updates.payment_deadline = body.payment_deadline || null;

    if (Array.isArray(body.items)) {
      const cleanItems = body.items.map(it => ({
        name: String(it.name || '').trim(),
        amount: Math.round(Number(it.amount) || 0)
      }));
      if (cleanItems.some(it => !it.name)) throw badRequest('All fee items must have a name');
      updates.total_amount = cleanItems.reduce((s, it) => s + it.amount, 0);

      await supabase.from('fee_structure_items').delete().eq('fee_structure_id', req.params.id);
      if (cleanItems.length) {
        await supabase.from('fee_structure_items').insert(
          cleanItems.map(it => ({ fee_structure_id: req.params.id, name: it.name, amount: it.amount }))
        );
      }
    }

    if (Array.isArray(body.class_ids)) {
      await supabase.from('fee_structure_classes').delete().eq('fee_structure_id', req.params.id);
      if (body.class_ids.length) {
        await supabase.from('fee_structure_classes').insert(
          body.class_ids.map(cid => ({ fee_structure_id: req.params.id, class_id: cid }))
        );
      }
    }

    if (Object.keys(updates).length === 0 && !body.items && !body.class_ids) {
      throw badRequest('No valid fields provided');
    }

    const { data, error } = await supabase
      .from('fee_structures')
      .update(updates)
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;
    if (!data) throw notFound('Fee structure not found');

    res.json({ ok: true, fee_structure: data });
  } catch (err) {
    next(err);
  }
});

app.delete('/api/bursar/fee-structures/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const { error } = await supabase.from('fee_structures').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true, message: 'Fee structure deleted' });
  } catch (err) {
    next(err);
  }
});

// ────────────────────────────────────────────────────────────
// 4. STUDENTS' ACCOUNTS
// ────────────────────────────────────────────────────────────
app.get('/api/bursar/students', requireBursaryAuth, async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const pageSize = Math.min(500, Math.max(1, parseInt(req.query.page_size, 10) || 25));
    const section = req.query.section ? String(req.query.section).trim() : '';
    const classId = req.query.class_id ? String(req.query.class_id).trim() : '';
    const q = req.query.q ? String(req.query.q).trim().toLowerCase() : '';
    const filter = req.query.filter ? String(req.query.filter).trim().toLowerCase() : '';
    const current = await getCurrentSessionName();

    let classCodeFilter = null;
    if (classId) {
      const { data: cls } = await supabase.from('classes').select('class_code').eq('id', classId).maybeSingle();
      classCodeFilter = cls?.class_code || null;
    }

    let studQuery = supabase
      .from('students')
      .select('id, full_name, admission_no, class, level, status')
      .order('full_name', { ascending: true });

    const { data: students, error } = await studQuery;
    if (error) throw error;

    let list = students || [];
    if (classCodeFilter) list = list.filter(s => s.class === classCodeFilter);
    if (section) {
      const sec = section.toLowerCase();
      list = list.filter(s => levelToSection(s.level || s.class) === sec);
    }
    if (q) {
      list = list.filter(s => {
        const hay = `${s.full_name || ''} ${s.admission_no || ''} ${s.class || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }

    // Load fee accounts for current session (or all if no session)
    const ids = list.map(s => s.id);
    let accountMap = {};
    if (ids.length) {
      let accQ = supabase.from('fee_accounts').select('*').in('student_id', ids);
      if (current.session) accQ = accQ.eq('session', current.session);
      const { data: accounts } = await accQ;
      for (const a of accounts || []) {
        // Prefer matching term if available
        if (!accountMap[a.student_id]) accountMap[a.student_id] = a;
        else if (current.term && a.term === current.term) accountMap[a.student_id] = a;
      }
    }

    let items = list.map(s => {
      const acc = accountMap[s.id];
      const total = Number(acc?.total_fee) || 0;
      const paid = Number(acc?.amount_paid) || 0;
      const outstanding = Math.max(0, total - paid);
      let status = 'Unbilled';
      if (total > 0 && outstanding === 0) status = 'Paid';
      else if (paid > 0 && outstanding > 0) status = 'Partial';
      else if (total > 0 && paid === 0) status = 'Outstanding';

      const secRaw = levelToSection(s.level || s.class);
      const sectionLabel = secRaw === 'nursery' ? 'Nursery'
        : secRaw === 'primary' ? 'Primary'
        : secRaw === 'secondary' ? 'Secondary' : 'Other';

      return {
        id: s.id,
        full_name: s.full_name,
        admission_number: s.admission_no,
        admission_no: s.admission_no,
        class_name: s.class,
        section: sectionLabel,
        total_fee: total,
        amount_paid: paid,
        outstanding,
        status
      };
    });

    if (filter === 'outstanding') items = items.filter(i => i.outstanding > 0 && i.amount_paid === 0);
    else if (filter === 'paid') items = items.filter(i => i.status === 'Paid');
    else if (filter === 'partial') items = items.filter(i => i.status === 'Partial');

    const total = items.length;
    const start = (page - 1) * pageSize;
    const pageItems = items.slice(start, start + pageSize);

    res.json({ items: pageItems, total, page, page_size: pageSize });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/students/export', requireBursaryAuth, async (req, res, next) => {
  try {
    // Reuse list logic lightly
    req.query.page_size = '500';
    req.query.page = '1';
    const { data: students } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class, level')
      .order('full_name');
    const { data: accounts } = await supabase.from('fee_accounts').select('*');

    const accByStudent = {};
    for (const a of accounts || []) {
      if (!accByStudent[a.student_id]) accByStudent[a.student_id] = a;
    }

    const header = ['Student', 'Admission No', 'Class', 'Total Fee', 'Amount Paid', 'Outstanding', 'Status'];
    const lines = [header.join(',')];
    for (const s of students || []) {
      const a = accByStudent[s.id];
      const total = Number(a?.total_fee) || 0;
      const paid = Number(a?.amount_paid) || 0;
      const out = Math.max(0, total - paid);
      let status = 'Unbilled';
      if (total > 0 && out === 0) status = 'Paid';
      else if (paid > 0 && out > 0) status = 'Partial';
      else if (total > 0) status = 'Outstanding';
      const cells = [s.full_name, s.admission_no, s.class, total, paid, out, status]
        .map(v => `"${String(v ?? '').replace(/"/g, '""')}"`);
      lines.push(cells.join(','));
    }
    const dataUrl = `data:text/csv;charset=utf-8,${encodeURIComponent(lines.join('\n'))}`;
    res.json({ ok: true, download_url: dataUrl, url: dataUrl });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/students/:id', requireBursaryAuth, async (req, res, next) => {
  try {
    const { data: student, error } = await supabase
      .from('students')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (error) throw error;
    if (!student) throw notFound('Student not found');

    const { data: accounts } = await supabase
      .from('fee_accounts')
      .select('*')
      .eq('student_id', student.id)
      .order('created_at', { ascending: false });

    const { data: pays } = await supabase
      .from('payments')
      .select('*')
      .eq('student_id', student.id)
      .order('created_at', { ascending: false })
      .limit(100);

    res.json({
      student: {
        id: student.id,
        full_name: student.full_name,
        admission_number: student.admission_no,
        class_name: student.class,
        level: student.level,
        status: student.status
      },
      fee_accounts: accounts || [],
      payments: (pays || []).map(shapePayment)
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/students/:id/fees', requireBursaryAuth, async (req, res, next) => {
  try {
    const studentId = req.params.id;
    const { data: student } = await supabase.from('students').select('id, full_name').eq('id', studentId).maybeSingle();
    if (!student) throw notFound('Student not found');

    const { data: accounts, error } = await supabase
      .from('fee_accounts')
      .select('*')
      .eq('student_id', studentId)
      .order('created_at', { ascending: false });
    if (error) throw error;

    const { data: pays } = await supabase
      .from('payments')
      .select('*')
      .eq('student_id', studentId)
      .order('created_at', { ascending: false });

    res.json({
      student_id: studentId,
      student_name: student.full_name,
      fee_accounts: accounts || [],
      transactions: (pays || []).map(shapePayment)
    });
  } catch (err) {
    next(err);
  }
});

// ────────────────────────────────────────────────────────────
// 5. FINANCIAL RECORDS
// ────────────────────────────────────────────────────────────
app.get('/api/bursar/records', requireBursaryAuth, async (req, res, next) => {
  try {
    const type = req.query.type ? String(req.query.type).trim().toLowerCase() : '';
    const from = req.query.from ? String(req.query.from).trim() : '';
    const to = req.query.to ? String(req.query.to).trim() : '';
    const session = req.query.session ? String(req.query.session).trim() : '';
    const term = req.query.term ? String(req.query.term).trim() : '';

    // Prefer financial_records table; fall back to payments as ledger
    try {
      let q = supabase.from('financial_records').select('*').order('date', { ascending: false }).limit(1000);
      if (type) q = q.eq('type', type);
      if (from) q = q.gte('date', from);
      if (to) q = q.lte('date', to);
      if (session) q = q.eq('session', session);
      if (term) q = q.eq('term', term);
      const { data, error } = await q;
      if (error) throw error;
      return res.json({ items: data || [], total: (data || []).length });
    } catch (_) {
      let q = supabase.from('payments').select('*').order('created_at', { ascending: false }).limit(1000);
      if (session) q = q.eq('session', session);
      if (term) q = q.eq('term', term);
      const { data, error } = await q;
      if (error) throw error;

      let items = (data || []).map(p => ({
        id: p.id,
        type: 'payment',
        reference: p.reference,
        description: `${p.category_name || 'Payment'} — ${p.student_name || 'Student'}`,
        amount: Number(p.amount) || 0,
        method: p.method || null,
        date: (p.created_at || '').slice(0, 10),
        recorded_by: p.recorded_by || p.verified_by || 'Bursar',
        status: normalizePaymentStatus(p.status),
        session: p.session,
        term: p.term
      }));

      if (type && type !== 'payment') items = [];
      if (from) items = items.filter(i => i.date >= from);
      if (to) items = items.filter(i => i.date <= to);

      res.json({ items, total: items.length });
    }
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/records/export', requireBursaryAuth, async (req, res, next) => {
  try {
    // Delegate to records logic by fetching payments
    const { data, error } = await supabase
      .from('payments')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(2000);
    if (error) throw error;

    const header = ['Date', 'Type', 'Reference', 'Description', 'Amount', 'Method', 'Status', 'Session', 'Term'];
    const lines = [header.join(',')];
    for (const p of data || []) {
      const cells = [
        (p.created_at || '').slice(0, 10),
        'payment',
        p.reference || '',
        `${p.category_name || 'Payment'} — ${p.student_name || ''}`,
        Number(p.amount) || 0,
        p.method || '',
        normalizePaymentStatus(p.status),
        p.session || '',
        p.term || ''
      ].map(v => `"${String(v).replace(/"/g, '""')}"`);
      lines.push(cells.join(','));
    }
    const dataUrl = `data:text/csv;charset=utf-8,${encodeURIComponent(lines.join('\n'))}`;
    res.json({ ok: true, download_url: dataUrl, url: dataUrl });
  } catch (err) {
    next(err);
  }
});

app.get('/api/bursar/reports/summary', requireBursaryAuth, async (req, res, next) => {
  try {
    const current = await getCurrentSessionName();
    const { data: pays } = await supabase.from('payments').select('*').limit(2000);
    const all = (pays || []).map(shapePayment);
    const successful = all.filter(t => t.status === 'successful');
    const pending = all.filter(t => t.status === 'pending');
    const rejected = all.filter(t => t.status === 'rejected');
    const collected = successful.reduce((s, t) => s + (Number(t.amount) || 0), 0);

    let outstanding = 0;
    try {
      const { data: accounts } = await supabase.from('fee_accounts').select('total_fee, amount_paid');
      outstanding = (accounts || []).reduce(
        (s, a) => s + Math.max(0, (Number(a.total_fee) || 0) - (Number(a.amount_paid) || 0)),
        0
      );
    } catch (_) {}

    res.json({
      session: current.session,
      term: current.term,
      total_collected: collected,
      outstanding_fees: outstanding,
      successful_count: successful.length,
      pending_count: pending.length,
      rejected_count: rejected.length,
      collection_rate: (collected + outstanding) > 0
        ? Math.round((collected / (collected + outstanding)) * 1000) / 10
        : 0
    });
  } catch (err) {
    next(err);
  }
});

// ────────────────────────────────────────────────────────────
// 6. MY PROFILE  (/api/bursary/profile*)
// ────────────────────────────────────────────────────────────
app.get('/api/bursary/profile', requireBursaryAuth, async (req, res, next) => {
  try {
    const id = req.staff?.id;
    if (!id) throw notFound('Profile not found');

    // Bursars may live in users or staff
    let user = null;
    if (req.staffSource === 'users' || true) {
      const { data } = await supabase.from('users').select('*').eq('id', id).maybeSingle();
      user = data;
    }
    if (!user) {
      const { data } = await supabase.from('staff').select('*').eq('id', id).maybeSingle();
      user = data;
    }
    if (!user) throw notFound('Profile not found');

    res.json({
      id: user.id,
      full_name: user.full_name,
      email: user.email,
      phone: user.primary_phone || null,
      department: user.department || 'Bursary',
      role: user.role || 'bursar',
      staff_id: user.user_code || user.staff_id || null,
      status: user.status || 'Active',
      last_login: user.last_login || null,
      created_at: user.created_at || null
    });
  } catch (err) {
    next(err);
  }
});

app.patch('/api/bursary/profile', requireBursaryAuth, async (req, res, next) => {
  try {
    const b = req.body || {};
    const updates = {};
    if (b.full_name !== undefined) updates.full_name = b.full_name;
    if (b.email !== undefined) {
      const email = String(b.email || '').trim().toLowerCase();
      if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw badRequest('Invalid email address');
      updates.email = email || null;
    }
    if (b.phone !== undefined) updates.primary_phone = b.phone || null;
    if (b.department !== undefined) updates.department = b.department || 'Bursary';
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided');
    updates.updated_at = new Date().toISOString();

    const table = req.staffSource === 'staff' ? 'staff' : 'users';
    const { data, error } = await supabase
      .from(table)
      .update(updates)
      .eq('id', req.staff.id)
      .select()
      .single();
    if (error) throw error;

    res.json({
      ok: true,
      message: 'Profile updated',
      profile: {
        id: data.id,
        full_name: data.full_name,
        email: data.email,
        phone: data.primary_phone || null,
        department: data.department || 'Bursary'
      }
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/bursary/profile/password', requireBursaryAuth, async (req, res, next) => {
  try {
    const { current_password, new_password } = req.body || {};
    if (!current_password || !new_password) throw badRequest('current_password and new_password are required');
    if (String(new_password).length < 8) throw badRequest('New password must be at least 8 characters');

    const table = req.staffSource === 'staff' ? 'staff' : 'users';
    const { data: user } = await supabase.from(table).select('*').eq('id', req.staff.id).maybeSingle();
    if (!user) throw notFound('Profile not found');

    const ok = await verifyDbPassword(current_password, user.password_hash);
    if (!ok) throw unauthorized('Current password is incorrect');

    const password_hash = await hashDbPassword(new_password);
    const patch = { password_hash };
    if (table === 'users') patch.password_changed_at = new Date().toISOString();

    const { error } = await supabase.from(table).update(patch).eq('id', req.staff.id);
    if (error) throw error;

    res.json({ ok: true, message: 'Password updated successfully' });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// 404 + ERROR HANDLER
// ============================================================
app.use((req, res) => res.status(404).json({ error: 'Endpoint not found', code: 'NOT_FOUND' }));

app.use((err, req, res, next) => {
  const status = err.status || 500;
  const code = err.code || 'INTERNAL';
  if (status >= 500) {
    console.error('[ERROR]', { message: err.message, code, path: req.path, method: req.method, stack: isProd ? undefined : err.stack });
  } else {
    console.warn('[WARN]', { message: err.message, code, path: req.path });
  }
  res.status(status).json({
    error: err.message || 'Internal server error',
    code,
    ...(isProd ? {} : { stack: err.stack })
  });
});

// ============================================================
// START
// ============================================================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Saint Academy API running on port ${PORT}`);
  console.log(`Environment: ${isProd ? 'production' : 'development'}`);
});