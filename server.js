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

// Single source of truth for role → portal destination.
function resolvePortalRedirect(role) {
  const r = normalizeRole(role);
  if (r === 'bursar' || r === 'bursary') {
    return { portal: 'bursary', redirect_to: '/bursary/dashboard' };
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

// Admin-only: Owner / Principal / Admin
function requireAdminAuth(req, res, next) {
  requireStaffAuth(req, res, (err) => {
    if (err) return next(err);
    if (!isAdminRole(req.staffRole)) return next(forbidden('Only the School Owner and Principal can access the Admin API'));
    next();
  });
}

// Bursary-only: Bursar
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
// AUTH — MANAGEMENT LOGIN (Owner / Principal / Bursar only)
// ============================================================
app.post('/api/auth/admin/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) throw badRequest('Email and password are required');

    const identity = await findIdentityByEmail(email);
    if (!identity) throw unauthorized('Invalid email or password');

    if (identity.status && identity.status.toLowerCase() !== 'active') {
      throw forbidden(`Account is currently ${identity.status}. Contact school administration.`);
    }

    // Only management roles may use this endpoint
    if (!isManagementRole(identity.role)) {
      throw forbidden(
        'This login is for Owner, Principal or Bursar only. Please use the staff portal instead.'
      );
    }

    const ok = await verifyDbPassword(password, identity.password_hash);
    if (!ok) throw unauthorized('Invalid email or password');

    const { portal, redirect_to } = resolvePortalRedirect(identity.role);

    const accessToken = signPortalToken({
      portal: identity.portal, // typically 'staff'
      sub: identity.id,
      role: identity.role || 'admin',
      source: identity.source
    });

    res.json({
      access_token: accessToken,
      portal,                 // 'admin' | 'bursary'
      staff_portal: identity.portal,
      role: identity.role,
      source: identity.source,
      redirect_to,            // /admin/ad-dashboard or /bursary/dashboard
      user: identity.profile
    });
  } catch (err) {
    next(err);
  }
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

// ============================================================
// AUTH — MANAGEMENT LOGIN (Owner + Principal + Bursar)
// ============================================================
// Used by /admin/ad-login.
//   Owner / Principal / Admin  → /admin/ad-dashboard
//   Bursar / Bursary           → /bursary/dashboard
// Any other role (e.g. Teacher) is rejected.
app.post('/api/auth/admin/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!email || !password) throw badRequest('Email and password are required');

    const identity = await findIdentityByEmail(email);
    if (!identity) throw unauthorized('Invalid email or password');

    // Only management roles may use this page.
    if (!isManagementRole(identity.role)) {
      throw forbidden(
        'This login is for school management only (Owner, Principal or Bursar). ' +
        'Please use the staff portal to sign in.'
      );
    }

    if (identity.status && identity.status.toLowerCase() !== 'active') {
      throw forbidden(`Account is currently ${identity.status}. Contact school administration.`);
    }

    const ok = await verifyDbPassword(password, identity.password_hash);
    if (!ok) throw unauthorized('Invalid email or password');

    const { portal, redirect_to } = resolvePortalRedirect(identity.role);

    const accessToken = signPortalToken({
      portal: 'staff',
      sub: identity.id,
      role: identity.role,
      source: identity.source
    });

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
// ADMIN — SHARED (4)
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
    const session_id = b.session_id || null;
    const all_subjects = b.all_subjects === true || b.all_subjects === 'true';
    const subject_ids = Array.isArray(b.subject_ids) ? b.subject_ids
      : (b.subject_id ? [b.subject_id] : []);

    if (!teacher_id || !class_id) throw badRequest('teacher_id and class_id are required');
    if (!['subject_teacher', 'form_teacher'].includes(type)) throw badRequest('type must be subject_teacher or form_teacher');
    if (type === 'subject_teacher' && !all_subjects && subject_ids.length === 0) throw badRequest('subject_ids is required for subject_teacher (or set all_subjects=true)');
    if (type === 'form_teacher' && subject_ids.length > 0) throw badRequest('subject_ids must not be provided for form_teacher');

    const { data: staffRow, error: sErr } = await supabase.from('staff').select('id, full_name').eq('id', teacher_id).maybeSingle();
    if (sErr) throw sErr;
    if (!staffRow) throw notFound('Teacher not found');

    const { data: classRow, error: cErr } = await supabase.from('classes').select('id, class_code, class_name').eq('id', class_id).maybeSingle();
    if (cErr) throw cErr;
    if (!classRow) throw notFound('Class not found');

    if (type === 'form_teacher') {
      const { data: existingForm } = await supabase.from('staff_assignments')
        .select('id, staff_id').eq('class_id', class_id).eq('assignment_type', 'form_teacher').maybeSingle();
      if (existingForm) throw badRequest('This class already has a form teacher. Unassign the current one first.');
      await supabase.from('staff').update({ form_class: classRow.class_code }).eq('id', teacher_id);
    }

    const rowsToInsert = [];
    if (type === 'form_teacher') {
      rowsToInsert.push({ staff_id: teacher_id, class_id, subject_id: null, assignment_type: 'form_teacher', session_id });
    } else if (all_subjects) {
      rowsToInsert.push({ staff_id: teacher_id, class_id, subject_id: null, assignment_type: 'subject_teacher', session_id });
    } else {
      for (const sid of subject_ids) {
        rowsToInsert.push({ staff_id: teacher_id, class_id, subject_id: sid, assignment_type: 'subject_teacher', session_id });
      }
    }

    const inserted = [];
    for (const r of rowsToInsert) {
      let dupQuery = supabase.from('staff_assignments').select('id')
        .eq('staff_id', r.staff_id).eq('class_id', r.class_id).eq('assignment_type', r.assignment_type);
      if (r.subject_id) dupQuery = dupQuery.eq('subject_id', r.subject_id);
      else dupQuery = dupQuery.is('subject_id', null);
      const { data: dup } = await dupQuery.maybeSingle();
      if (dup) continue;

      const { data, error } = await supabase.from('staff_assignments').insert(r).select().single();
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
    const sessionId = String(req.query?.session_id || '').trim() || null;
    let query = supabase.from('staff_assignments').select(`
      id, staff_id, class_id, subject_id, assignment_type, session_id,
      staff:staff_id ( id, full_name ),
      classes:class_id ( id, class_name ),
      subjects:subject_id ( id, name )
    `).order('created_at', { ascending: false });
    if (sessionId) query = query.eq('session_id', sessionId);

    const { data, error } = await query;
    if (error) throw error;

    res.json((data || []).map(a => ({
      id: a.id,
      teacher_id: a.staff_id,
      teacher_name: a.staff?.full_name || null,
      class_id: a.class_id,
      class_name: a.classes?.class_name || null,
      type: a.assignment_type || 'subject_teacher',
      subject_id: a.subject_id || null,
      subject_name: a.subjects?.name || null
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
    const { data: classRows, error } = await supabase.from('classes')
      .select('id, class_code, class_name, level, arm, room, capacity, teacher_id, status')
      .order('level').order('class_name');
    if (error) throw error;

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

    res.json((classRows || []).map(c => {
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