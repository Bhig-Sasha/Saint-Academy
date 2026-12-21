// ============================================================
// Saint Academy — API Server
// ============================================================

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');

const app = express();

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
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

app.use(express.json({ limit: '10mb' }));

// ============================================================
// SUPABASE CLIENT
// ============================================================
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  }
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
// JWT HELPERS (HS256)
// ============================================================
function signPortalToken(payload, expiresInSeconds = 60 * 60 * 24) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({
    ...payload,
    iss: 'saint-academy-api',
    aud: 'saint-academy-portals',
    exp: Math.floor(Date.now() / 1000) + expiresInSeconds
  })).toString('base64url');

  const signature = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');

  return `${header}.${body}.${signature}`;
}

function verifyPortalToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;

  const [header, body, signature] = parts;
  const expectedSig = crypto
    .createHmac('sha256', TOKEN_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');

  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }

  if (!payload?.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

// ============================================================
// PASSWORD VERIFICATION + HASHING
// ============================================================
async function verifyDbPassword(plainPassword, passwordHash) {
  if (!plainPassword || !passwordHash) return false;
  const { data, error } = await supabase.rpc('verify_password_hash', {
    plain_password: plainPassword,
    stored_hash: passwordHash
  });
  if (error) {
    console.error('Password verification RPC error:', error.message);
    return false;
  }
  return data === true;
}

async function hashDbPassword(plainPassword) {
  const { data, error } = await supabase.rpc('hash_password', {
    plain_password: plainPassword
  });
  if (error) throw error;
  if (!data) throw new AppError('Password hashing failed', 500, 'HASH_FAILED');
  return data;
}

function sanitizeParent(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}

function sanitizeStaff(row) {
  if (!row) return null;
  const { password_hash, ...safe } = row;
  return safe;
}

// ============================================================
// AUTH MIDDLEWARE
// ============================================================
function extractBearerToken(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    throw unauthorized('Missing or invalid authorization header');
  }
  return authHeader.slice(7).trim();
}

async function requireParentAuth(req, res, next) {
  try {
    const token = extractBearerToken(req);
    const payload = verifyPortalToken(token);

    if (!payload || !payload.sub) throw unauthorized('Invalid or expired session token');
    if (payload.portal !== 'parent') {
      throw forbidden('Parent Portal access only: staff or unauthorized accounts cannot access parent endpoints');
    }

    const { data: parent, error } = await supabase
      .from('parents')
      .select('*')
      .eq('id', payload.sub)
      .maybeSingle();

    if (error) throw error;
    if (!parent) throw forbidden('Parent profile not found');
    if (parent.status && parent.status.toLowerCase() !== 'active') {
      throw forbidden(`Parent account is ${parent.status}`);
    }

    req.parent = sanitizeParent(parent);
    next();
  } catch (err) {
    next(err instanceof AppError ? err : unauthorized(err.message));
  }
}

async function requireStaffAuth(req, res, next) {
  try {
    const token = extractBearerToken(req);
    const payload = verifyPortalToken(token);

    if (!payload || !payload.sub) throw unauthorized('Invalid or expired session token');
    if (payload.portal !== 'staff') {
      throw forbidden('Staff Portal access only: parent or unauthorized accounts cannot access staff endpoints');
    }

    const { data: staff, error } = await supabase
      .from('staff')
      .select('*')
      .eq('id', payload.sub)
      .maybeSingle();

    if (error) throw error;
    if (!staff) throw forbidden('Staff profile not found');
    if (staff.status && staff.status.toLowerCase() !== 'active') {
      throw forbidden(`Staff account is currently ${staff.status}. Contact school administration.`);
    }

    req.staff = sanitizeStaff(staff);
    next();
  } catch (err) {
    next(err instanceof AppError ? err : unauthorized(err.message));
  }
}

function requireStaffPermission(permissionKey) {
  return (req, res, next) => {
    const perms = Array.isArray(req.staff?.permissions)
      ? req.staff.permissions
      : (typeof req.staff?.permissions === 'object' && req.staff.permissions !== null
          ? Object.values(req.staff.permissions)
          : []);

    const role = (req.staff?.role || '').toLowerCase();
    if (role === 'admin' || role === 'principal' || perms.includes('*') || perms.includes(permissionKey)) {
      return next();
    }
    return next(forbidden(`Missing required permission: ${permissionKey}`));
  };
}

// ============================================================
// SHARED HELPERS
// ============================================================
async function assertStudentOwnership(parentId, studentId) {
  const { data: student, error } = await supabase
    .from('students')
    .select('*')
    .eq('id', studentId)
    .eq('parent_id', parentId)
    .single();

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
    const { data, error } = await supabase
      .from('classes')
      .select('id, class_code, class_name, level, arm')
      .eq('id', raw)
      .maybeSingle();
    if (error) throw error;
    if (data) return data;
  }

  const { data: exact, error: exactErr } = await supabase
    .from('classes')
    .select('id, class_code, class_name, level, arm')
    .eq('class_code', raw)
    .maybeSingle();
  if (exactErr) throw exactErr;
  if (exact) return exact;

  const { data: byCode, error: codeErr } = await supabase
    .from('classes')
    .select('id, class_code, class_name, level, arm')
    .ilike('class_code', raw)
    .maybeSingle();
  if (codeErr) throw codeErr;
  return byCode || null;
}

async function getAssignedClassMeta(staffId) {
  const { data: assignments, error } = await supabase
    .from('staff_assignments')
    .select(`
      class_id,
      subject,
      assignment_type,
      classes:class_id (
        id, class_code, class_name, level, arm
      )
    `)
    .eq('staff_id', staffId);

  if (error) throw error;

  const list = assignments || [];
  const classIds = [...new Set(list.map(a => a.class_id).filter(Boolean))];
  const classCodes = [...new Set(list.map(a => a.classes?.class_code).filter(Boolean))];
  return { assignments: list, classIds, classCodes };
}

async function assertStaffOwnsClass(staffId, classIdOrCode) {
  const cls = await resolveClassByIdOrCode(classIdOrCode);
  if (!cls) throw notFound('Class not found');

  const { classIds, classCodes } = await getAssignedClassMeta(staffId);
  const owns = classIds.includes(cls.id) || classCodes.includes(cls.class_code);
  if (!owns) throw forbidden('You are not assigned to this class');
  return cls;
}

function isValidDateString(str) {
  return str && /^\d{4}-\d{2}-\d{2}$/.test(str) && !Number.isNaN(Date.parse(str));
}

// Rate limiter for login endpoints
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' }
});

// ============================================================
// HEALTH
// ============================================================
app.get('/health', async (req, res) => {
  try {
    const { error } = await supabase.from('parents').select('id', { count: 'exact', head: true });
    if (error) throw error;
    res.status(200).json({
      status: 'ok',
      school: 'Saint Academy',
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    res.status(503).json({ status: 'unavailable', error: err.message });
  }
});

// ============================================================
// PUBLIC
// ============================================================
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
// AUTH — PARENT LOGIN
// ============================================================
app.post('/api/auth/parent/login', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) throw badRequest('Email and password are required');

    const { data: parent, error } = await supabase
      .from('parents')
      .select('*')
      .ilike('email', email)
      .maybeSingle();

    if (error) throw error;
    if (!parent) throw unauthorized('Invalid email or password');
    if (parent.status && parent.status.toLowerCase() !== 'active') {
      throw forbidden(`Parent account is ${parent.status}`);
    }

    const isValid = await verifyDbPassword(password, parent.password_hash);
    if (!isValid) throw unauthorized('Invalid email or password');

    const accessToken = signPortalToken({ portal: 'parent', sub: parent.id });

    res.json({
      access_token: accessToken,
      portal: 'parent',
      parent: sanitizeParent(parent)
    });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// AUTH — STAFF LOGIN
// ============================================================
app.post('/api/auth/staff/login', loginLimiter, async (req, res, next) => {
  try {
    const identifier = String(req.body?.identifier || req.body?.email || req.body?.staff_id || '').trim();
    const password = String(req.body?.password || '');

    if (!identifier || !password) throw badRequest('Staff ID or email and password are required');

    const isEmail = identifier.includes('@');
    let query = supabase.from('staff').select('*');
    query = isEmail
      ? query.ilike('email', identifier.toLowerCase())
      : query.ilike('staff_id', identifier);

    const { data: staff, error } = await query.maybeSingle();
    if (error) throw error;
    if (!staff) throw unauthorized('Invalid Staff ID, email, or password');
    if (staff.status && staff.status.toLowerCase() !== 'active') {
      throw forbidden(`Staff account is currently ${staff.status}. Contact school administration.`);
    }

    const isValid = await verifyDbPassword(password, staff.password_hash);
    if (!isValid) throw unauthorized('Invalid Staff ID, email, or password');

    const accessToken = signPortalToken({ portal: 'staff', sub: staff.id });

    res.json({
      access_token: accessToken,
      portal: 'staff',
      staff: sanitizeStaff(staff)
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/staff/resolve', async (req, res, next) => {
  try {
    const staffId = String(req.body?.staff_id || '').trim();
    if (!staffId) throw badRequest('staff_id is required');

    const { data, error } = await supabase
      .from('staff')
      .select('email, status')
      .ilike('staff_id', staffId)
      .maybeSingle();

    if (error) throw error;
    if (!data || (data.status && data.status.toLowerCase() !== 'active')) {
      throw notFound('Active staff account not found for this Staff ID');
    }
    res.json({ email: data.email });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — PROFILE
// ============================================================
app.get('/api/me', requireParentAuth, (req, res) => {
  res.json(req.parent);
});

app.patch('/api/me', requireParentAuth, async (req, res, next) => {
  try {
    const allowed = [
      'title', 'full_name', 'gender', 'dob', 'relationship', 'occupation',
      'address', 'primary_phone', 'alt_phone', 'whatsapp', 'preferred_contact',
      'email'
    ];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid fields provided for update');

    const { data, error } = await supabase
      .from('parents')
      .update(updates)
      .eq('id', req.parent.id)
      .select()
      .single();

    if (error) throw error;
    res.json(sanitizeParent(data));
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — CHANGE PASSWORD
// ============================================================
app.post('/api/me/password', requireParentAuth, async (req, res, next) => {
  try {
    const currentPassword = String(req.body?.current_password || '');
    const newPassword = String(req.body?.new_password || '');

    if (!currentPassword || !newPassword) {
      throw badRequest('current_password and new_password are required');
    }
    if (newPassword.length < 8) throw badRequest('New password must be at least 8 characters');
    if (!/[A-Z]/.test(newPassword)) throw badRequest('New password must contain an uppercase letter');
    if (!/\d/.test(newPassword)) throw badRequest('New password must contain a number');
    if (!/[^A-Za-z0-9]/.test(newPassword)) throw badRequest('New password must contain a special character');
    if (newPassword === currentPassword) throw badRequest('New password must be different from the current password');

    const { data: parent, error } = await supabase
      .from('parents')
      .select('id, password_hash')
      .eq('id', req.parent.id)
      .maybeSingle();
    if (error) throw error;
    if (!parent) throw notFound('Parent profile not found');

    const ok = await verifyDbPassword(currentPassword, parent.password_hash);
    if (!ok) throw unauthorized('Current password is incorrect');

    const hashed = await hashDbPassword(newPassword);

    const { error: updErr } = await supabase
      .from('parents')
      .update({ password_hash: hashed })
      .eq('id', req.parent.id);
    if (updErr) throw updErr;

    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — PROFILE PHOTO
// ============================================================
app.post('/api/me/photo', requireParentAuth, async (req, res, next) => {
  try {
    const { data_url } = req.body || {};
    if (!data_url || !/^data:image\/(png|jpe?g);base64,/i.test(data_url)) {
      throw badRequest('Provide data_url as a base64-encoded PNG or JPEG');
    }

    const m = /^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i.exec(data_url);
    const mime = m[1].toLowerCase();
    const b64 = m[2];
    const buffer = Buffer.from(b64, 'base64');
    if (buffer.length > 2 * 1024 * 1024) {
      throw badRequest('Photo must be 2 MB or smaller');
    }

    const ext = mime.split('/')[1].replace('jpeg', 'jpg');
    const path = `${req.parent.id}/avatar.${ext}`;

    const { error: upErr } = await supabase.storage
      .from('parent-photos')
      .upload(path, buffer, { contentType: mime, upsert: true });
    if (upErr) throw upErr;

    const { data: pub } = supabase.storage.from('parent-photos').getPublicUrl(path);
    const url = pub?.publicUrl || null;
    if (!url) throw new AppError('Could not build public URL', 500, 'STORAGE');

    const { data, error } = await supabase
      .from('parents')
      .update({ photo_url: url })
      .eq('id', req.parent.id)
      .select()
      .single();
    if (error) throw error;

    res.json({ photo_url: url, parent: sanitizeParent(data) });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — CHILDREN
// ============================================================
app.get('/api/children', requireParentAuth, async (req, res, next) => {
  try {
    const { data, error } = await supabase
      .from('students')
      .select('*')
      .eq('parent_id', req.parent.id)
      .order('full_name', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/children/:studentId', requireParentAuth, async (req, res, next) => {
  try {
    const student = await assertStudentOwnership(req.parent.id, req.params.studentId);
    res.json(student);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — ACADEMICS
// ============================================================
app.get('/api/children/:studentId/academics', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: results, error } = await supabase
      .from('academic_results')
      .select(`
        id, session, term, ca_score, exam_score, total_score, grade, published,
        subject_id,
        subjects:subject_id ( id, name, class )
      `)
      .eq('student_id', req.params.studentId)
      .eq('published', true)
      .order('session', { ascending: false })
      .order('term', { ascending: true });

    if (error) throw error;

    const grouped = {};
    for (const row of results || []) {
      const key = `${row.session}||${row.term}`;
      if (!grouped[key]) {
        grouped[key] = { session: row.session, term: row.term, subjects: [], totalScore: 0, subjectCount: 0 };
      }
      grouped[key].subjects.push({
        subjectId: row.subject_id,
        subjectName: row.subjects?.name || 'Unknown Subject',
        ca: row.ca_score,
        exam: row.exam_score,
        total: row.total_score,
        grade: row.grade
      });
      grouped[key].totalScore += row.total_score || 0;
      grouped[key].subjectCount += 1;
    }

    const groupedArray = Object.values(grouped).map(g => ({
      ...g,
      average: g.subjectCount > 0 ? Math.round(g.totalScore / g.subjectCount) : 0
    }));

    res.json({ raw: results || [], grouped: groupedArray });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — ATTENDANCE
// ============================================================
app.get('/api/children/:studentId/attendance', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: records, error } = await supabase
      .from('attendance')
      .select('*')
      .eq('student_id', req.params.studentId)
      .order('date', { ascending: false })
      .limit(500);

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

    summary.rate = summary.total > 0
      ? Math.round(((summary.present + summary.late * 0.5 + summary.excused * 0.8) / summary.total) * 100)
      : 0;

    res.json({ summary, records: safe });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — TIMETABLE
// ============================================================
app.get('/api/children/:studentId/timetable', requireParentAuth, async (req, res, next) => {
  try {
    const student = await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: cls, error: clsErr } = await supabase
      .from('classes')
      .select('id, class_code, class_name, level, arm')
      .ilike('class_name', student.class || '')
      .maybeSingle();
    if (clsErr) throw clsErr;
    if (!cls) return res.json({ class: null, timetable: [] });

    const { data: rows, error } = await supabase
      .from('timetable')
      .select('id, day_of_week, start_time, end_time, subject, room')
      .eq('class_id', cls.id)
      .order('day_of_week')
      .order('start_time');
    if (error) throw error;

    res.json({ class: cls, timetable: rows || [] });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — FEES
// ============================================================
app.get('/api/children/:studentId/fees', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: accounts, error } = await supabase
      .from('fee_accounts')
      .select(`
        *,
        fee_transactions ( id, reference, amount, method, status, paid_at )
      `)
      .eq('student_id', req.params.studentId)
      .order('session', { ascending: false })
      .order('term', { ascending: true });

    if (error) throw error;

    const enriched = (accounts || []).map(acc => {
      const totalPaid = (acc.fee_transactions || [])
        .filter(t => t.status === 'Verified')
        .reduce((sum, t) => sum + (t.amount || 0), 0);

      const outstanding = Math.max(0, (acc.total_fee || 0) - Math.max(acc.amount_paid || 0, totalPaid));
      return { ...acc, verified_paid: totalPaid, outstanding };
    });

    res.json(enriched);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — FEE PAYMENT INITIATION
// ============================================================
app.post('/api/children/:studentId/fees/pay', requireParentAuth, async (req, res, next) => {
  try {
    const student = await assertStudentOwnership(req.parent.id, req.params.studentId);
    const { category, amount, session, term } = req.body || {};

    const amt = Number(amount);
    if (!amt || amt <= 0) throw badRequest('amount must be a positive number');
    if (!category) throw badRequest('category is required');

    let accQuery = supabase
      .from('fee_accounts')
      .select('id, total_fee, amount_paid, session, term')
      .eq('student_id', student.id);

    if (session) accQuery = accQuery.eq('session', session);
    if (term) accQuery = accQuery.eq('term', term);

    const { data: acc, error: accErr } = await accQuery
      .order('session', { ascending: false })
      .limit(1)
      .maybeSingle();
    if (accErr) throw accErr;
    if (!acc) throw notFound('No fee account found for this student for the selected period');

    const reference = 'PAY-' + Date.now() + '-' + Math.floor(Math.random() * 9000 + 1000);

    const { data: txn, error: txnErr } = await supabase
      .from('fee_transactions')
      .insert({
        fee_account_id: acc.id,
        reference,
        amount: amt,
        method: category,
        status: 'Pending'
      })
      .select()
      .single();
    if (txnErr) throw txnErr;

    res.status(201).json({
      ok: true,
      reference: txn.reference,
      amount: txn.amount,
      status: txn.status,
      fee_account_id: acc.id,
      next_step: 'Complete payment via the school payment channel using this reference.'
    });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — ASSIGNMENTS
// ============================================================
app.get('/api/children/:studentId/assignments', requireParentAuth, async (req, res, next) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('student_id', req.params.studentId)
      .order('due_date', { ascending: true });

    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — ANNOUNCEMENTS & EVENTS
// ============================================================
app.get('/api/announcements', requireParentAuth, async (req, res, next) => {
  try {
    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', req.parent.id);
    if (childErr) throw childErr;

    const audienceValues = buildAudienceFilter(children || []);

    const { data, error } = await supabase
      .from('announcements')
      .select('*')
      .in('audience', audienceValues)
      .order('pinned', { ascending: false })
      .order('published_at', { ascending: false });

    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/events', requireParentAuth, async (req, res, next) => {
  try {
    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', req.parent.id);
    if (childErr) throw childErr;

    const audienceValues = buildAudienceFilter(children || []);

    const { data, error } = await supabase
      .from('school_events')
      .select('*')
      .in('audience', audienceValues)
      .order('event_date', { ascending: true });

    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// PARENT — FAMILY SUMMARY
// ============================================================
app.get('/api/summary', requireParentAuth, async (req, res, next) => {
  try {
    const parent = req.parent;

    const { data: children, error } = await supabase
      .from('students')
      .select('*')
      .eq('parent_id', parent.id)
      .order('full_name');
    if (error) throw error;

    const childList = children || [];
    const childIds = childList.map(c => c.id);

    let totalAssessed = 0, totalPaid = 0, outstanding = 0;
    let pendingAssignments = 0, totalPresent = 0, totalAtt = 0;

    if (childIds.length > 0) {
      const { data: accounts } = await supabase
        .from('fee_accounts')
        .select('total_fee, amount_paid')
        .in('student_id', childIds);

      (accounts || []).forEach(a => {
        totalAssessed += a.total_fee || 0;
        totalPaid += a.amount_paid || 0;
        outstanding += Math.max(0, (a.total_fee || 0) - (a.amount_paid || 0));
      });

      const { data: asg } = await supabase
        .from('assignments')
        .select('status')
        .in('student_id', childIds);
      pendingAssignments = (asg || []).filter(a => a.status === 'Pending' || a.status === 'Overdue').length;

      const { data: att } = await supabase
        .from('attendance')
        .select('status')
        .in('student_id', childIds);
      (att || []).forEach(r => {
        totalAtt += 1;
        if (r.status === 'Present' || r.status === 'Late') totalPresent += 1;
      });
    }

    res.json({
      parent: {
        id: parent.id,
        parent_id: parent.parent_id,
        full_name: parent.full_name,
        title: parent.title,
        email: parent.email
      },
      children: childList,
      counts: {
        linked_students: childList.length,
        outstanding_fees: outstanding,
        pending_assignments: pendingAssignments,
        attendance_rate: totalAtt > 0 ? Math.round((totalPresent / totalAtt) * 100) : 0
      },
      fees: { total_assessed: totalAssessed, total_paid: totalPaid, outstanding }
    });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — PROFILE
// ============================================================
app.get('/api/staff/me', requireStaffAuth, (req, res) => {
  res.json(req.staff);
});

app.patch('/api/staff/me', requireStaffAuth, async (req, res, next) => {
  try {
    const allowed = ['title', 'full_name', 'gender', 'dob', 'primary_phone', 'alt_phone', 'whatsapp', 'address'];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }
    if (Object.keys(updates).length === 0) throw badRequest('No valid profile fields provided for update');

    updates.updated_at = new Date().toISOString();

    const { data, error } = await supabase
      .from('staff')
      .update(updates)
      .eq('id', req.staff.id)
      .select()
      .single();

    if (error) throw error;
    res.json(sanitizeStaff(data));
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — CLASSES & SUBJECTS
// ============================================================
app.get('/api/staff/classes', requireStaffAuth, async (req, res, next) => {
  try {
    const { assignments, classCodes } = await getAssignedClassMeta(req.staff.id);

    const studentCountsByCode = {};
    if (classCodes.length > 0) {
      const { data: studentRows, error: countErr } = await supabase
        .from('students')
        .select('class')
        .in('class', classCodes);
      if (countErr) throw countErr;
      (studentRows || []).forEach(s => {
        if (s.class) studentCountsByCode[s.class] = (studentCountsByCode[s.class] || 0) + 1;
      });
    }

    const result = assignments.map(a => {
      const code = a.classes?.class_code || '—';
      return {
        class_id: a.class_id,
        class_code: code,
        class_name: a.classes?.class_name || '—',
        level: a.classes?.level || '',
        arm: a.classes?.arm || '',
        subject: a.subject || null,
        student_count: code !== '—' ? (studentCountsByCode[code] || 0) : 0,
        is_form_class: a.assignment_type === 'form_teacher',
        assignment_type: a.assignment_type || 'subject_teacher'
      };
    });

    res.json(result);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/subjects', requireStaffAuth, async (req, res, next) => {
  try {
    const { assignments, classCodes } = await getAssignedClassMeta(req.staff.id);

    const studentCountsByCode = {};
    if (classCodes.length > 0) {
      const { data: studentRows, error: countErr } = await supabase
        .from('students')
        .select('class')
        .in('class', classCodes);
      if (countErr) throw countErr;
      (studentRows || []).forEach(s => {
        if (s.class) studentCountsByCode[s.class] = (studentCountsByCode[s.class] || 0) + 1;
      });
    }

    const subjectMap = {};
    for (const a of assignments) {
      const subjectName = a.subject;
      if (!subjectName) continue;
      const key = subjectName.toLowerCase();

      if (!subjectMap[key]) {
        subjectMap[key] = {
          id: key,
          name: subjectName,
          code: subjectName.slice(0, 3).toUpperCase(),
          level: a.classes?.level || '',
          classes: []
        };
      }

      const alreadyAdded = subjectMap[key].classes.some(c => c.class_id === a.class_id);
      if (!alreadyAdded && a.classes) {
        const code = a.classes.class_code;
        subjectMap[key].classes.push({
          class_id: a.class_id,
          class_code: code,
          class_name: a.classes.class_name,
          level: a.classes.level,
          arm: a.classes.arm,
          student_count: code ? (studentCountsByCode[code] || 0) : 0
        });
      }
    }

    res.json(Object.values(subjectMap).sort((a, b) => a.name.localeCompare(b.name)));
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — SUMMARY / DASHBOARD
// ============================================================
app.get('/api/staff/summary', requireStaffAuth, async (req, res, next) => {
  try {
    const staff = req.staff;
    const { assignments, classIds, classCodes } = await getAssignedClassMeta(staff.id);
    const subjects = [...new Set(assignments.map(a => a.subject).filter(Boolean))];

    let studentsCount = 0;
    if (classCodes.length > 0) {
      const { count, error: sErr } = await supabase
        .from('students')
        .select('id', { count: 'exact', head: true })
        .in('class', classCodes);
      if (sErr) throw sErr;
      studentsCount = count || 0;
    }

    let pendingAssignments = 0;
    let pendingResults = 0;

    if (classCodes.length > 0) {
      const { data: students } = await supabase
        .from('students')
        .select('id')
        .in('class', classCodes);
      const studentIds = (students || []).map(s => s.id);

      if (studentIds.length > 0) {
        const { count: asgCount } = await supabase
          .from('assignments')
          .select('id', { count: 'exact', head: true })
          .in('student_id', studentIds)
          .eq('status', 'Submitted');
        pendingAssignments = asgCount || 0;

        const { count: resCount } = await supabase
          .from('academic_results')
          .select('id', { count: 'exact', head: true })
          .in('student_id', studentIds)
          .eq('published', false);
        pendingResults = resCount || 0;
      }
    }

    const today = new Date();
    const dayName = today.toLocaleDateString('en-GB', { weekday: 'long' });

    let todaySchedule = [];
    if (classIds.length > 0) {
      const { data: lessons, error: lErr } = await supabase
        .from('timetable')
        .select(`
          id, start_time, end_time, room, subject,
          classes:class_id ( class_code, class_name )
        `)
        .in('class_id', classIds)
        .eq('day_of_week', dayName)
        .order('start_time', { ascending: true });

      if (!lErr && lessons) {
        todaySchedule = lessons.map(l => ({
          time: l.start_time ? String(l.start_time).slice(0, 5) : '—',
          subject: l.subject || '—',
          class: l.classes?.class_code || '—',
          room: l.room || ''
        }));
      }
    }

    const responsibilities = [];
    const formClass = staff.form_class || null;

    if (formClass) {
      const todayISO = today.toISOString().slice(0, 10);
      let attendanceDone = false;

      const { data: classStudents } = await supabase
        .from('students')
        .select('id')
        .eq('class', formClass);
      const ids = (classStudents || []).map(s => s.id);

      if (ids.length > 0) {
        const { count } = await supabase
          .from('attendance')
          .select('id', { count: 'exact', head: true })
          .in('student_id', ids)
          .eq('date', todayISO);
        attendanceDone = (count || 0) > 0;
      }

      responsibilities.push({
        title: 'Form Teacher',
        description: `${formClass} Attendance`,
        done: attendanceDone,
        link: 'Record Attendance'
      });
      responsibilities.push({
        title: 'Student Records',
        description: `${formClass} · ${studentsCount} students`,
        done: true,
        link: 'View Class'
      });
      responsibilities.push({
        title: 'General Class Remarks',
        description: 'Monthly remarks for form class',
        done: false,
        link: 'Manage'
      });
    }

    const { data: announcements } = await supabase
      .from('announcements')
      .select('title, category, sender, published_at')
      .in('audience', ['all', 'staff'])
      .order('published_at', { ascending: false })
      .limit(3);

    res.json({
      staff: {
        id: staff.id,
        staff_id: staff.staff_id,
        full_name: staff.full_name,
        email: staff.email,
        department: staff.department || null,
        permissions: staff.permissions || []
      },
      section: staff.section || 'School',
      role: staff.role || 'Teacher',
      form_class: formClass,
      classes_count: classIds.length,
      subjects_count: subjects.length,
      students_count: studentsCount,
      assignments_count: pendingAssignments,
      pending_results: pendingResults,
      today_schedule: todaySchedule,
      responsibilities,
      announcements: (announcements || []).map(a => ({
        title: a.title,
        category: a.category,
        sender: a.sender,
        when: a.published_at
          ? new Date(a.published_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
          : ''
      }))
    });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — STUDENTS
// ============================================================
app.get('/api/staff/students', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);

    const requestedClass = req.query?.class ? String(req.query.class).trim() : null;
    const targetCodes = requestedClass
      ? classCodes.filter(c => c.toLowerCase() === requestedClass.toLowerCase())
      : classCodes;
    if (targetCodes.length === 0) return res.json([]);

    const { data, error } = await supabase
      .from('students')
      .select('*')
      .in('class', targetCodes)
      .order('full_name', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/students/:id', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student, error } = await supabase
      .from('students')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (error) throw error;
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }
    res.json(student);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/students/:id/attendance', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }

    const { data, error } = await supabase
      .from('attendance')
      .select('*')
      .eq('student_id', req.params.id)
      .order('date', { ascending: false })
      .limit(500);
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/students/:id/academics', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }

    const { data, error } = await supabase
      .from('academic_results')
      .select(`
        id, session, term, ca_score, exam_score, total_score, grade, published,
        subject_id,
        subjects:subject_id ( id, name, class )
      `)
      .eq('student_id', req.params.id)
      .order('session', { ascending: false })
      .order('term', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/students/:id/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }

    const { data, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('student_id', req.params.id)
      .order('due_date', { ascending: true });
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — ATTENDANCE
// ============================================================
app.get('/api/staff/classes/:classId/students', requireStaffAuth, async (req, res, next) => {
  try {
    const cls = await assertStaffOwnsClass(req.staff.id, req.params.classId);

    const { data: students, error: sErr } = await supabase
      .from('students')
      .select('*')
      .eq('class', cls.class_code)
      .order('full_name', { ascending: true });
    if (sErr) throw sErr;

    const dateFilter = req.query?.date ? String(req.query.date).trim() : null;
    if (dateFilter && !isValidDateString(dateFilter)) throw badRequest('date must be YYYY-MM-DD');

    const studentIds = (students || []).map(s => s.id);
    let attendanceRecords = [];

    if (studentIds.length > 0) {
      let q = supabase
        .from('attendance')
        .select('*')
        .in('student_id', studentIds)
        .order('date', { ascending: false });
      if (dateFilter) q = q.eq('date', dateFilter);

      const { data: attRows, error: aErr } = await q.limit(500);
      if (aErr) throw aErr;
      attendanceRecords = attRows || [];
    }

    res.json({ class: cls, students: students || [], attendance: attendanceRecords });
  } catch (err) {
    next(err);
  }
});

async function upsertAttendanceRecords(records, date, noteDefault) {
  for (const r of records) {
    if (!r.student_id) continue;
    const noteText = r.note || r.remark || noteDefault;

    const { data: existing } = await supabase
      .from('attendance')
      .select('id')
      .eq('student_id', r.student_id)
      .eq('date', date)
      .maybeSingle();

    if (existing?.id) {
      await supabase.from('attendance').update({
        status: r.status || 'Present',
        arrival_time: r.arrival_time || null,
        note: noteText
      }).eq('id', existing.id);
    } else {
      await supabase.from('attendance').insert({
        student_id: r.student_id,
        date,
        status: r.status || 'Present',
        arrival_time: r.arrival_time || null,
        note: noteText
      });
    }
  }
}

app.post('/api/staff/classes/:classId/attendance/draft', requireStaffAuth, async (req, res, next) => {
  try {
    await assertStaffOwnsClass(req.staff.id, req.params.classId);

    const date = req.body?.date || new Date().toISOString().slice(0, 10);
    if (!isValidDateString(date)) throw badRequest('date must be YYYY-MM-DD');

    const records = Array.isArray(req.body?.records) ? req.body.records : [];
    await upsertAttendanceRecords(records, date, 'Draft');

    res.json({ ok: true, mode: 'draft', date, count: records.length });
  } catch (err) {
    next(err);
  }
});

app.post('/api/staff/classes/:classId/attendance/submit', requireStaffAuth, async (req, res, next) => {
  try {
    await assertStaffOwnsClass(req.staff.id, req.params.classId);

    const date = req.body?.date || new Date().toISOString().slice(0, 10);
    if (!isValidDateString(date)) throw badRequest('date must be YYYY-MM-DD');

    const records = Array.isArray(req.body?.records) ? req.body.records : [];
    await upsertAttendanceRecords(records, date, `Submitted by ${req.staff.full_name}`);

    res.json({ ok: true, mode: 'submitted', date, count: records.length });
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/attendance/history', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);

    const { data: students, error: sErr } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .in('class', classCodes);
    if (sErr) throw sErr;

    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);

    const { data: rows, error: aErr } = await supabase
      .from('attendance')
      .select('*')
      .in('student_id', studentIds)
      .order('date', { ascending: false })
      .limit(300);
    if (aErr) throw aErr;

    const enriched = (rows || []).map(r => ({
      ...r,
      student_name: studentMap[r.student_id]?.full_name || 'Student',
      admission_no: studentMap[r.student_id]?.admission_no || '',
      class: studentMap[r.student_id]?.class || ''
    }));

    res.json(enriched);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — ASSIGNMENTS
// ============================================================
app.get('/api/staff/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);

    const { data: students, error: sErr } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .in('class', classCodes);
    if (sErr) throw sErr;

    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);

    const { data: rows, error } = await supabase
      .from('assignments')
      .select('*')
      .in('student_id', studentIds)
      .neq('status', 'archived')
      .order('created_at', { ascending: false });
    if (error) throw error;

    const enriched = (rows || []).map(r => ({
      ...r,
      student_name: studentMap[r.student_id]?.full_name || null,
      class_code: studentMap[r.student_id]?.class || null
    }));

    res.json(enriched);
  } catch (err) {
    next(err);
  }
});

app.post('/api/staff/assignments', requireStaffAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const targetClassCode = body.class_code || body.class || null;

    if (targetClassCode) {
      await assertStaffOwnsClass(req.staff.id, targetClassCode);
    }

    let studentIds = [];
    if (body.student_id) {
      const { classCodes } = await getAssignedClassMeta(req.staff.id);
      const { data: student } = await supabase
        .from('students')
        .select('id, class')
        .eq('id', body.student_id)
        .maybeSingle();
      if (!student || !classCodes.includes(student.class)) {
        throw notFound('Student not found in your assigned classes');
      }
      studentIds = [body.student_id];
    } else if (targetClassCode) {
      const { data: classStudents } = await supabase
        .from('students')
        .select('id')
        .ilike('class', String(targetClassCode).trim());
      studentIds = (classStudents || []).map(s => s.id);
    }

    if (studentIds.length === 0) throw badRequest('Target student_id or class with students is required');
    if (!body.title) throw badRequest('title is required');

    const inserts = studentIds.map(sid => ({
      student_id: sid,
      title: body.title,
      subject: body.subject || req.staff.department || 'General',
      teacher: req.staff.full_name,
      assigned_date: body.assigned_date || new Date().toISOString().slice(0, 10),
      due_date: body.due_date || new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10),
      instructions: body.instructions || null,
      status: body.status || 'Pending',
      feedback: null,
      score: null
    }));

    const { data, error } = await supabase.from('assignments').insert(inserts).select();
    if (error) throw error;
    res.status(201).json(data.length === 1 ? data[0] : data);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/assignments/:id/submissions', requireStaffAuth, async (req, res, next) => {
  try {
    const { data: assignment, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();
    if (error) throw error;
    if (!assignment) throw notFound('Assignment not found');

    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .eq('id', assignment.student_id)
      .maybeSingle();

    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Assignment not found in your assigned classes');
    }

    const studentsList = [{
      id: student.id,
      full_name: student.full_name,
      admission_no: student.admission_no,
      class: student.class,
      submission_status: assignment.status || 'Pending',
      score: assignment.score || null,
      feedback: assignment.feedback || null
    }];

    const stats = {
      submitted: studentsList.filter(s => s.submission_status === 'Submitted').length,
      reviewed: studentsList.filter(s => s.submission_status === 'Reviewed').length,
      pending: studentsList.filter(s => s.submission_status === 'Pending' || s.submission_status === 'Overdue').length
    };

    res.json({ assignment, students: studentsList, stats });
  } catch (err) {
    next(err);
  }
});

app.post('/api/staff/assignments/:id/submissions/:studentId/review', requireStaffAuth, async (req, res, next) => {
  try {
    const { score, feedback } = req.body || {};

    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.studentId)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }

    const { data, error } = await supabase
      .from('assignments')
      .update({
        status: 'Reviewed',
        score: score !== undefined && score !== null ? String(score) : null,
        feedback: feedback || `Reviewed by ${req.staff.full_name}`
      })
      .eq('id', req.params.id)
      .eq('student_id', req.params.studentId)
      .select()
      .maybeSingle();

    if (error) throw error;
    if (!data) throw notFound('Assignment submission not found');
    res.json({ ok: true, assignment: data });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — RESULTS
// ============================================================
app.get('/api/staff/results', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);

    const { data: students } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .in('class', classCodes);

    const studentMap = {};
    (students || []).forEach(s => { studentMap[s.id] = s; });
    const studentIds = Object.keys(studentMap);
    if (studentIds.length === 0) return res.json([]);

    let query = supabase
      .from('academic_results')
      .select(`
        id, session, term, ca_score, exam_score, total_score, grade, published,
        subject_id, student_id, created_at,
        subjects:subject_id ( id, name, class )
      `)
      .in('student_id', studentIds)
      .order('session', { ascending: false })
      .order('term', { ascending: true });

    if (req.query.session) query = query.eq('session', req.query.session);
    if (req.query.term) query = query.eq('term', req.query.term);
    if (req.query.published !== undefined) query = query.eq('published', req.query.published === 'true');
    if (req.query.student_id) query = query.eq('student_id', req.query.student_id);

    const { data, error } = await query.limit(1000);
    if (error) throw error;

    const enriched = (data || []).map(r => ({
      ...r,
      student_name: studentMap[r.student_id]?.full_name || null,
      admission_no: studentMap[r.student_id]?.admission_no || null,
      class_code: studentMap[r.student_id]?.class || null
    }));

    res.json(enriched);
  } catch (err) {
    next(err);
  }
});

app.post('/api/staff/results', requireStaffAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const required = ['student_id', 'subject_id', 'session', 'term'];
    for (const f of required) {
      if (!body[f]) throw badRequest(`${f} is required`);
    }

    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', body.student_id)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Student not found in your assigned classes');
    }

    const ca = body.ca_score != null ? Number(body.ca_score) : null;
    const exam = body.exam_score != null ? Number(body.exam_score) : null;
    const total = body.total_score != null
      ? Number(body.total_score)
      : (ca != null && exam != null ? ca + exam : null);

    const { data: existing } = await supabase
      .from('academic_results')
      .select('id')
      .eq('student_id', body.student_id)
      .eq('subject_id', body.subject_id)
      .eq('session', body.session)
      .eq('term', body.term)
      .maybeSingle();

    let result;
    if (existing?.id) {
      const { data, error } = await supabase
        .from('academic_results')
        .update({
          ca_score: ca,
          exam_score: exam,
          total_score: total,
          grade: body.grade || null,
          published: body.published === true
        })
        .eq('id', existing.id)
        .select()
        .single();
      if (error) throw error;
      result = data;
    } else {
      const { data, error } = await supabase
        .from('academic_results')
        .insert({
          student_id: body.student_id,
          subject_id: body.subject_id,
          session: body.session,
          term: body.term,
          ca_score: ca,
          exam_score: exam,
          total_score: total,
          grade: body.grade || null,
          published: body.published === true
        })
        .select()
        .single();
      if (error) throw error;
      result = data;
    }

    res.status(existing ? 200 : 201).json(result);
  } catch (err) {
    next(err);
  }
});

app.patch('/api/staff/results/:id/publish', requireStaffAuth, async (req, res, next) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);

    const { data: row } = await supabase
      .from('academic_results')
      .select('id, student_id')
      .eq('id', req.params.id)
      .maybeSingle();
    if (!row) throw notFound('Result not found');

    const { data: student } = await supabase
      .from('students')
      .select('class')
      .eq('id', row.student_id)
      .maybeSingle();
    if (!student || !classCodes.includes(student.class)) {
      throw notFound('Result not found in your assigned classes');
    }

    const publish = req.body?.published !== false;

    const { data, error } = await supabase
      .from('academic_results')
      .update({ published: publish })
      .eq('id', req.params.id)
      .select()
      .single();
    if (error) throw error;
    res.json(data);
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — TIMETABLE
// ============================================================
app.get('/api/staff/timetable', requireStaffAuth, async (req, res, next) => {
  try {
    const { classIds } = await getAssignedClassMeta(req.staff.id);
    if (classIds.length === 0) return res.json([]);

    let query = supabase
      .from('timetable')
      .select(`
        id, day_of_week, start_time, end_time, subject, room,
        classes:class_id ( id, class_code, class_name, level, arm )
      `)
      .in('class_id', classIds)
      .order('day_of_week')
      .order('start_time');

    if (req.query.day) query = query.eq('day_of_week', req.query.day);

    const { data, error } = await query;
    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    next(err);
  }
});

app.get('/api/staff/classes/:classId/timetable', requireStaffAuth, async (req, res, next) => {
  try {
    const cls = await assertStaffOwnsClass(req.staff.id, req.params.classId);

    const { data, error } = await supabase
      .from('timetable')
      .select('*')
      .eq('class_id', cls.id)
      .order('day_of_week')
      .order('start_time');
    if (error) throw error;
    res.json({ class: cls, timetable: data || [] });
  } catch (err) {
    next(err);
  }
});

// ============================================================
// STAFF — SUBJECTS / TEACHING WORKSPACE
// ============================================================

/**
 * Build the subjects + assigned classes structure used by the
 * Teaching Workspace page.
 */
async function getStaffSubjectsWorkspace(staffId) {
  const { data: assignments, error } = await supabase
    .from('staff_assignments')
    .select(`
      id,
      class_id,
      subject,
      subject_id,
      assignment_type,
      classes:class_id (
        id, class_code, class_name, level, arm
      )
    `)
    .eq('staff_id', staffId);

  if (error) throw error;

  const list = assignments || [];
  const bySubject = new Map();

  for (const row of list) {
    const subjectKey = String(row.subject_id || row.subject || 'general').toLowerCase();
    const subjectName = row.subject || 'General';
    const subjectId = row.subject_id || subjectKey;

    if (!bySubject.has(subjectKey)) {
      bySubject.set(subjectKey, {
        id: subjectId,
        name: subjectName,
        code: null,
        level: row.classes?.level || null,
        classes: [],
        permissions: {
          can_create_assignments: true,
          can_record_assessments: true,
          can_view_performance: true,
          can_manage_records: true
        }
      });
    }

    const entry = bySubject.get(subjectKey);
    if (row.classes?.id) {
      // Count students in this class
      let studentCount = 0;
      if (row.classes.class_code) {
        const { count } = await supabase
          .from('students')
          .select('id', { count: 'exact', head: true })
          .eq('class', row.classes.class_code);
        studentCount = count || 0;
      }

      // Avoid duplicate class entries
      if (!entry.classes.some(c => String(c.class_id) === String(row.classes.id))) {
        entry.classes.push({
          class_id: row.classes.id,
          class_code: row.classes.class_code,
          class_name: row.classes.class_name,
          level: row.classes.level,
          arm: row.classes.arm,
          student_count: studentCount
        });
      }

      // Prefer a concrete level if available
      if (!entry.level && row.classes.level) entry.level = row.classes.level;
    }
  }

  // Optionally enrich with real subject rows if you have a subjects table
  const subjectIds = [...bySubject.values()]
    .map(s => s.id)
    .filter(id => /^[0-9a-f-]{36}$/i.test(String(id)));

  if (subjectIds.length) {
    const { data: subjectRows } = await supabase
      .from('subjects')
      .select('id, name, code, level')
      .in('id', subjectIds);

    (subjectRows || []).forEach(s => {
      const key = String(s.id).toLowerCase();
      const entry = bySubject.get(key);
      if (entry) {
        entry.name = s.name || entry.name;
        entry.code = s.code || null;
        entry.level = s.level || entry.level;
      }
    });
  }

  return [...bySubject.values()].sort((a, b) =>
    String(a.name || '').localeCompare(String(b.name || ''))
  );
}

// List all subjects + classes for the logged-in staff member
app.get('/api/staff/subjects', requireStaffAuth, async (req, res, next) => {
  try {
    const subjects = await getStaffSubjectsWorkspace(req.staff.id);
    res.json({ subjects, count: subjects.length });
  } catch (err) {
    next(err);
  }
});

// Single subject detail
app.get('/api/staff/subjects/:subjectId', requireStaffAuth, async (req, res, next) => {
  try {
    const subjects = await getStaffSubjectsWorkspace(req.staff.id);
    const subject = subjects.find(
      s => String(s.id) === String(req.params.subjectId)
    );
    if (!subject) throw notFound('Subject not found in your assignments');

    res.json({
      ...subject,
      permissions: subject.permissions || {
        can_create_assignments: true,
        can_record_assessments: true,
        can_view_performance: true,
        can_manage_records: true
      }
    });
  } catch (err) {
    next(err);
  }
});

// Class detail under a subject (what the drawer calls)
app.get(
  '/api/staff/subjects/:subjectId/classes/:classId',
  requireStaffAuth,
  async (req, res, next) => {
    try {
      const cls = await assertStaffOwnsClass(req.staff.id, req.params.classId);

      // Students in the class
      const { data: students, error: sErr } = await supabase
        .from('students')
        .select('id, full_name, admission_no, class, status')
        .eq('class', cls.class_code)
        .order('full_name', { ascending: true });
      if (sErr) throw sErr;

      const studentIds = (students || []).map(s => s.id);

      // Recent attendance summaries (last 10 distinct dates)
      let attendance_records = [];
      if (studentIds.length) {
        const { data: attRows } = await supabase
          .from('attendance')
          .select('date, status')
          .in('student_id', studentIds)
          .order('date', { ascending: false })
          .limit(400);

        const byDate = {};
        (attRows || []).forEach(r => {
          if (!byDate[r.date]) {
            byDate[r.date] = { date: r.date, present: 0, absent: 0, late: 0 };
          }
          if (r.status === 'Present') byDate[r.date].present += 1;
          else if (r.status === 'Absent') byDate[r.date].absent += 1;
          else if (r.status === 'Late') byDate[r.date].late += 1;
        });
        attendance_records = Object.values(byDate).slice(0, 10);
      }

      // Assignments for students in this class
      let assignments = [];
      if (studentIds.length) {
        const { data: asg } = await supabase
          .from('assignments')
          .select('id, title, due_date, status, subject')
          .in('student_id', studentIds)
          .neq('status', 'archived')
          .order('due_date', { ascending: false })
          .limit(30);
        // de-dupe by title+due_date for class-level view
        const seen = new Set();
        assignments = (asg || []).filter(a => {
          const key = `${a.title}|${a.due_date}`;
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
      }

      // Assessments / results summary
      let assessments = [];
      if (studentIds.length) {
        const { data: resRows } = await supabase
          .from('academic_results')
          .select(`
            id, total_score, published, created_at,
            subjects:subject_id ( name )
          `)
          .in('student_id', studentIds)
          .order('created_at', { ascending: false })
          .limit(50);

        const bySubject = {};
        (resRows || []).forEach(r => {
          const name = r.subjects?.name || 'Assessment';
          if (!bySubject[name]) {
            bySubject[name] = { title: name, scores: [], recorded_at: r.created_at };
          }
          if (r.total_score != null) bySubject[name].scores.push(Number(r.total_score));
        });
        assessments = Object.values(bySubject).map(a => ({
          title: a.title,
          average: a.scores.length
            ? Math.round(a.scores.reduce((x, y) => x + y, 0) / a.scores.length)
            : null,
          recorded_at: a.recorded_at
            ? new Date(a.recorded_at).toLocaleDateString('en-GB')
            : null
        }));
      }

      res.json({
        class: cls,
        class_teacher_name: req.staff.full_name,
        students: students || [],
        stats: {
          students_count: (students || []).length,
          assignments_count: assignments.length,
          assessments_count: assessments.length,
          average_score: assessments.length
            ? Math.round(
                assessments
                  .filter(a => a.average != null)
                  .reduce((s, a) => s + a.average, 0) /
                  Math.max(1, assessments.filter(a => a.average != null).length)
              )
            : null
        },
        attendance_records,
        assignments,
        assessments
      });
    } catch (err) {
      next(err);
    }
  }
);

// ============================================================
// 404 + ERROR HANDLER
// ============================================================
app.use((req, res) => {
  res.status(404).json({ error: 'Endpoint not found', code: 'NOT_FOUND' });
});

app.use((err, req, res, next) => {
  const status = err.status || 500;
  const code = err.code || 'INTERNAL';

  if (status >= 500) {
    console.error('[ERROR]', {
      message: err.message,
      code,
      path: req.path,
      method: req.method,
      stack: isProd ? undefined : err.stack
    });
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
// START SERVER
// ============================================================
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Saint Academy API running on port ${PORT}`);
  console.log(`Environment: ${isProd ? 'production' : 'development'}`);
});