// Saint Academy — API Server
// Single-file Express server for Render deployment
// Database: Supabase (PostgreSQL) — service_role key, bypasses RLS
// Auth: Direct table auth against public.parents and public.staff with scoped tokens

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const app = express();

// ============================================================
// CORS (set CLIENT_URL in Render)
// ============================================================
app.use(cors({
  origin: process.env.CLIENT_URL || '*',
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
// SCOPED PORTAL TOKEN HELPERS (HS256)
// ============================================================
const TOKEN_SECRET =
  process.env.PORTAL_JWT_SECRET ||
  process.env.JWT_SECRET ||
  'saint-academy-dev-secret-change-in-production';

function signPortalToken(payload, expiresInSeconds = 60 * 60 * 24) {
  const header = Buffer.from(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' })
  ).toString('base64url');

  const body = Buffer.from(
    JSON.stringify({
      ...payload,
      exp: Math.floor(Date.now() / 1000) + expiresInSeconds
    })
  ).toString('base64url');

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
  } catch (_) {
    return null;
  }

  if (!payload?.exp || payload.exp < Math.floor(Date.now() / 1000)) {
    return null;
  }

  return payload;
}

// Verify bcrypt/pgcrypto password_hash stored on public.parents or public.staff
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

function sanitizeParent(parentRow) {
  if (!parentRow) return null;
  const { password_hash, ...safe } = parentRow;
  return safe;
}

function sanitizeStaff(staffRow) {
  if (!staffRow) return null;
  const { password_hash, ...safe } = staffRow;
  return safe;
}

// ============================================================
// HEALTH CHECK
// ============================================================
app.get('/health', async (req, res) => {
  try {
    const { error } = await supabase
      .from('parents')
      .select('id', { count: 'exact', head: true });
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
// AUTH MIDDLEWARE — STRICT PORTAL ISOLATION
// ============================================================

function extractBearerToken(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    const e = new Error('Missing or invalid authorization header');
    e.status = 401;
    throw e;
  }
  return authHeader.slice(7).trim();
}

// Parent-only middleware: accepts ONLY tokens scoped to portal === 'parent'
async function requireParentAuth(req, res, next) {
  try {
    const token = extractBearerToken(req);
    const payload = verifyPortalToken(token);

    if (!payload || !payload.sub) {
      return res.status(401).json({ error: 'Invalid or expired session token' });
    }

    if (payload.portal !== 'parent') {
      return res.status(403).json({
        error: 'Parent Portal access only: staff or unauthorized accounts cannot access parent endpoints'
      });
    }

    const { data: parent, error } = await supabase
      .from('parents')
      .select('*')
      .eq('id', payload.sub)
      .maybeSingle();

    if (error) throw error;
    if (!parent) {
      return res.status(403).json({ error: 'Parent profile not found' });
    }
    if (parent.status && parent.status.toLowerCase() !== 'active') {
      return res.status(403).json({ error: `Parent account is ${parent.status}` });
    }

    req.parent = sanitizeParent(parent);
    next();
  } catch (err) {
    res.status(err.status || 401).json({ error: err.message });
  }
}

// Staff-only middleware: accepts ONLY tokens scoped to portal === 'staff'
async function requireStaffAuth(req, res, next) {
  try {
    const token = extractBearerToken(req);
    const payload = verifyPortalToken(token);

    if (!payload || !payload.sub) {
      return res.status(401).json({ error: 'Invalid or expired session token' });
    }

    if (payload.portal !== 'staff') {
      return res.status(403).json({
        error: 'Staff Portal access only: parent or unauthorized accounts cannot access staff endpoints'
      });
    }

    const { data: staff, error } = await supabase
      .from('staff')
      .select('*')
      .eq('id', payload.sub)
      .maybeSingle();

    if (error) throw error;
    if (!staff) {
      return res.status(403).json({ error: 'Staff profile not found' });
    }
    if (staff.status && staff.status.toLowerCase() !== 'active') {
      return res.status(403).json({
        error: `Staff account is currently ${staff.status}. Contact school administration.`
      });
    }

    req.staff = sanitizeStaff(staff);
    next();
  } catch (err) {
    res.status(err.status || 401).json({ error: err.message });
  }
}

// Optional permission guard for granular staff routes
function requireStaffPermission(permissionKey) {
  return (req, res, next) => {
    const perms = Array.isArray(req.staff?.permissions) ? req.staff.permissions : [];
    const role = (req.staff?.role || '').toLowerCase();
    if (role === 'admin' || role === 'principal' || perms.includes('*') || perms.includes(permissionKey)) {
      return next();
    }
    return res.status(403).json({
      error: `Missing required permission: ${permissionKey}`
    });
  };
}

// ============================================================
// PARENT HELPERS
// ============================================================

async function assertStudentOwnership(parentId, studentId) {
  const { data: student, error } = await supabase
    .from('students')
    .select('*')
    .eq('id', studentId)
    .eq('parent_id', parentId)
    .single();

  if (error || !student) {
    const e = new Error('Student not found or not linked to your account');
    e.status = 404;
    throw e;
  }
  return student;
}

function buildAudienceFilter(children) {
  const classes = [...new Set(children.map(c => `class:${c.class}`))];
  const levels = [...new Set(children.map(c => `level:${c.level}`))];
  return ['all', ...levels, ...classes];
}

// ============================================================
// STAFF HELPERS
// ============================================================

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

  const { data: byCode, error: codeErr } = await supabase
    .from('classes')
    .select('id, class_code, class_name, level, arm')
    .ilike('class_code', raw)
    .maybeSingle();
  if (codeErr) throw codeErr;
  return byCode || null;
}

// ============================================================
// PUBLIC ROUTES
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
// SEPARATE PORTAL LOGIN ENDPOINTS
// ============================================================

// POST /api/auth/parent/login — ONLY authenticates against public.parents
app.post('/api/auth/parent/login', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const { data: parent, error } = await supabase
      .from('parents')
      .select('*')
      .ilike('email', email)
      .maybeSingle();

    if (error) throw error;
    if (!parent) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (parent.status && parent.status.toLowerCase() !== 'active') {
      return res.status(403).json({ error: `Parent account is ${parent.status}` });
    }

    const isValid = await verifyDbPassword(password, parent.password_hash);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const accessToken = signPortalToken({
      portal: 'parent',
      sub: parent.id
    });

    res.json({
      access_token: accessToken,
      portal: 'parent',
      parent: sanitizeParent(parent)
    });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// POST /api/auth/staff/login — ONLY authenticates against public.staff (Staff ID or Email)
app.post('/api/auth/staff/login', async (req, res) => {
  try {
    const identifier = String(
      req.body?.identifier || req.body?.email || req.body?.staff_id || ''
    ).trim();
    const password = String(req.body?.password || '');

    if (!identifier || !password) {
      return res.status(400).json({ error: 'Staff ID or email and password are required' });
    }

    const isEmail = identifier.includes('@');
    let query = supabase.from('staff').select('*');
    query = isEmail
      ? query.ilike('email', identifier.toLowerCase())
      : query.ilike('staff_id', identifier);

    const { data: staff, error } = await query.maybeSingle();
    if (error) throw error;

    if (!staff) {
      return res.status(401).json({ error: 'Invalid Staff ID, email, or password' });
    }

    if (staff.status && staff.status.toLowerCase() !== 'active') {
      return res.status(403).json({
        error: `Staff account is currently ${staff.status}. Contact school administration.`
      });
    }

    const isValid = await verifyDbPassword(password, staff.password_hash);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid Staff ID, email, or password' });
    }

    const accessToken = signPortalToken({
      portal: 'staff',
      sub: staff.id
    });

    res.json({
      access_token: accessToken,
      portal: 'staff',
      staff: sanitizeStaff(staff)
    });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — PARENT PROFILE
// ============================================================

app.get('/api/me', requireParentAuth, async (req, res) => {
  res.json(req.parent);
});

app.patch('/api/me', requireParentAuth, async (req, res) => {
  try {
    const allowed = [
      'title', 'full_name', 'gender', 'dob', 'relationship', 'occupation',
      'address', 'primary_phone', 'alt_phone', 'whatsapp', 'preferred_contact'
    ];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: 'No valid fields provided for update' });
    }

    updates.updated_at = new Date().toISOString();

    const { data, error } = await supabase
      .from('parents')
      .update(updates)
      .eq('id', req.parent.id)
      .select()
      .single();

    if (error) throw error;
    res.json(sanitizeParent(data));
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — LINKED CHILDREN (PARENT PORTAL)
// ============================================================

app.get('/api/children', requireParentAuth, async (req, res) => {
  try {
    const { data: children, error } = await supabase
      .from('students')
      .select('*')
      .eq('parent_id', req.parent.id)
      .order('full_name', { ascending: true });

    if (error) throw error;
    res.json(children);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.get('/api/children/:studentId', requireParentAuth, async (req, res) => {
  try {
    const student = await assertStudentOwnership(req.parent.id, req.params.studentId);
    res.json(student);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — ACADEMIC RESULTS (PARENT PORTAL)
// ============================================================

app.get('/api/children/:studentId/academics', requireParentAuth, async (req, res) => {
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
        grouped[key] = {
          session: row.session,
          term: row.term,
          subjects: [],
          totalScore: 0,
          subjectCount: 0
        };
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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — ATTENDANCE (PARENT PORTAL)
// ============================================================

app.get('/api/children/:studentId/attendance', requireParentAuth, async (req, res) => {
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
      const s = r.status;
      if (s === 'Present') acc.present += 1;
      else if (s === 'Absent') acc.absent += 1;
      else if (s === 'Late') acc.late += 1;
      else if (s === 'Excused') acc.excused += 1;
      return acc;
    }, { total: 0, present: 0, absent: 0, late: 0, excused: 0 });

    summary.rate = summary.total > 0
      ? Math.round(((summary.present + summary.late * 0.5 + summary.excused * 0.8) / summary.total) * 100)
      : 0;

    res.json({ summary, records: safe });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — FEES (PARENT PORTAL)
// ============================================================

app.get('/api/children/:studentId/fees', requireParentAuth, async (req, res) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: accounts, error } = await supabase
      .from('fee_accounts')
      .select(`
        *,
        fee_transactions (
          id, reference, amount, method, status, paid_at
        )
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

      return {
        ...acc,
        verified_paid: totalPaid,
        outstanding
      };
    });

    res.json(enriched);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — ASSIGNMENTS (PARENT PORTAL)
// ============================================================

app.get('/api/children/:studentId/assignments', requireParentAuth, async (req, res) => {
  try {
    await assertStudentOwnership(req.parent.id, req.params.studentId);

    const { data: assignments, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('student_id', req.params.studentId)
      .order('due_date', { ascending: true });

    if (error) throw error;
    res.json(assignments || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — ANNOUNCEMENTS & EVENTS (PARENT PORTAL)
// ============================================================

app.get('/api/announcements', requireParentAuth, async (req, res) => {
  try {
    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', req.parent.id);

    if (childErr) throw childErr;

    const audienceValues = buildAudienceFilter(children || []);

    const { data: announcements, error } = await supabase
      .from('announcements')
      .select('*')
      .in('audience', audienceValues)
      .order('pinned', { ascending: false })
      .order('published_at', { ascending: false });

    if (error) throw error;
    res.json(announcements || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

app.get('/api/events', requireParentAuth, async (req, res) => {
  try {
    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', req.parent.id);

    if (childErr) throw childErr;

    const audienceValues = buildAudienceFilter(children || []);

    const { data: events, error } = await supabase
      .from('school_events')
      .select('*')
      .in('audience', audienceValues)
      .order('event_date', { ascending: true });

    if (error) throw error;
    res.json(events || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — FAMILY SUMMARY (PARENT PORTAL)
// ============================================================

app.get('/api/summary', requireParentAuth, async (req, res) => {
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

    let totalAssessed = 0;
    let totalPaid = 0;
    let outstanding = 0;
    let pendingAssignments = 0;
    let totalPresent = 0;
    let totalAtt = 0;

    if (childIds.length > 0) {
      const { data: accounts } = await supabase
        .from('fee_accounts')
        .select('total_fee, amount_paid, student_id')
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
      fees: {
        total_assessed: totalAssessed,
        total_paid: totalPaid,
        outstanding
      }
    });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// STAFF PORTAL — ENDPOINTS (STAFF TABLE & TOKEN ENFORCED)
// ============================================================

// Optional lookup for active staff email by Staff ID
app.post('/api/staff/resolve', async (req, res) => {
  try {
    const staffId = String(req.body?.staff_id || '').trim();
    if (!staffId) {
      return res.status(400).json({ error: 'staff_id is required' });
    }

    const { data, error } = await supabase
      .from('staff')
      .select('email, status')
      .ilike('staff_id', staffId)
      .maybeSingle();

    if (error) throw error;
    if (!data || (data.status && data.status.toLowerCase() !== 'active')) {
      return res.status(404).json({ error: 'Active staff account not found for this Staff ID' });
    }

    res.json({ email: data.email });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/staff/me — signed-in staff member's own profile & access metadata
app.get('/api/staff/me', requireStaffAuth, async (req, res) => {
  res.json(req.staff);
});

// PATCH /api/staff/me — update allowed personal profile fields for the signed-in staff member
app.patch('/api/staff/me', requireStaffAuth, async (req, res) => {
  try {
    const allowed = [
      'title', 'full_name', 'gender', 'dob',
      'primary_phone', 'alt_phone', 'whatsapp', 'address'
    ];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: 'No valid profile fields provided for update' });
    }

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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/classes — all classes assigned to this staff member
app.get('/api/staff/classes', requireStaffAuth, async (req, res) => {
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
        if (s.class) {
          studentCountsByCode[s.class] = (studentCountsByCode[s.class] || 0) + 1;
        }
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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/subjects — subjects assigned to this staff member with their classes
app.get('/api/staff/subjects', requireStaffAuth, async (req, res) => {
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
        if (s.class) {
          studentCountsByCode[s.class] = (studentCountsByCode[s.class] || 0) + 1;
        }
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

    const result = Object.values(subjectMap).sort((a, b) => a.name.localeCompare(b.name));
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/summary — dashboard stats, schedule, responsibilities
app.get('/api/staff/summary', requireStaffAuth, async (req, res) => {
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
      const { count: asgCount } = await supabase
        .from('assignments')
        .select('id', { count: 'exact', head: true })
        .in('class', classCodes)
        .eq('status', 'Submitted');
      pendingAssignments = asgCount || 0;

      const { count: resCount } = await supabase
        .from('academic_results')
        .select('id', { count: 'exact', head: true })
        .eq('published', false);
      pendingResults = resCount || 0;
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
          time: l.start_time ? l.start_time.slice(0, 5) : '—',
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
      const { data: formClassRow } = await supabase
        .from('classes')
        .select('id')
        .eq('class_code', formClass)
        .maybeSingle();

      let attendanceDone = false;
      if (formClassRow?.id) {
        const { count } = await supabase
          .from('attendance')
          .select('id', { count: 'exact', head: true })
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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// STAFF PORTAL — STUDENTS ENDPOINTS
// ============================================================

// GET /api/staff/students — list of students across this teacher's classes
app.get('/api/staff/students', requireStaffAuth, async (req, res) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);
    if (classCodes.length === 0) return res.json([]);

    const requestedClass = req.query?.class ? String(req.query.class).trim() : null;
    const targetCodes = requestedClass
      ? classCodes.filter(c => c.toLowerCase() === requestedClass.toLowerCase())
      : classCodes;

    if (targetCodes.length === 0) return res.json([]);

    const { data: students, error } = await supabase
      .from('students')
      .select('*')
      .in('class', targetCodes)
      .order('full_name', { ascending: true });

    if (error) throw error;
    res.json(students || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/students/:id — full student profile (within assigned classes)
app.get('/api/staff/students/:id', requireStaffAuth, async (req, res) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);

    const { data: student, error } = await supabase
      .from('students')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (error) throw error;
    if (!student || !classCodes.includes(student.class)) {
      return res.status(404).json({ error: 'Student not found in your assigned classes' });
    }

    res.json(student);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/students/:id/attendance — student attendance tab
app.get('/api/staff/students/:id/attendance', requireStaffAuth, async (req, res) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);

    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();

    if (!student || !classCodes.includes(student.class)) {
      return res.status(404).json({ error: 'Student not found in your assigned classes' });
    }

    const { data: records, error } = await supabase
      .from('attendance')
      .select('*')
      .eq('student_id', req.params.id)
      .order('date', { ascending: false })
      .limit(500);

    if (error) throw error;
    res.json(records || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/students/:id/academics — student academic tab
app.get('/api/staff/students/:id/academics', requireStaffAuth, async (req, res) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);

    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();

    if (!student || !classCodes.includes(student.class)) {
      return res.status(404).json({ error: 'Student not found in your assigned classes' });
    }

    const { data: results, error } = await supabase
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
    res.json(results || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/students/:id/assignments — student assignments tab
app.get('/api/staff/students/:id/assignments', requireStaffAuth, async (req, res) => {
  try {
    const { classCodes } = await getAssignedClassMeta(req.staff.id);

    const { data: student } = await supabase
      .from('students')
      .select('id, class')
      .eq('id', req.params.id)
      .maybeSingle();

    if (!student || !classCodes.includes(student.class)) {
      return res.status(404).json({ error: 'Student not found in your assigned classes' });
    }

    const { data: assignments, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('student_id', req.params.id)
      .order('due_date', { ascending: true });

    if (error) throw error;
    res.json(assignments || []);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// STAFF PORTAL — ATTENDANCE ENDPOINTS
// ============================================================

// GET /api/staff/classes/:classId/students — load register & fetch draft/submitted attendance
app.get('/api/staff/classes/:classId/students', requireStaffAuth, async (req, res) => {
  try {
    const cls = await resolveClassByIdOrCode(req.params.classId);
    if (!cls) return res.status(404).json({ error: 'Class not found' });

    const { data: students, error: sErr } = await supabase
      .from('students')
      .select('*')
      .eq('class', cls.class_code)
      .order('full_name', { ascending: true });

    if (sErr) throw sErr;

    const dateFilter = req.query?.date ? String(req.query.date).trim() : null;
    const studentIds = (students || []).map(s => s.id);

    let attendanceRecords = [];
    if (studentIds.length > 0) {
      let q = supabase
        .from('attendance')
        .select('*')
        .in('student_id', studentIds)
        .order('date', { ascending: false });

      if (dateFilter) {
        q = q.eq('date', dateFilter);
      }

      const { data: attRows, error: aErr } = await q.limit(500);
      if (aErr) throw aErr;
      attendanceRecords = attRows || [];
    }

    res.json({
      class: cls,
      students: students || [],
      attendance: attendanceRecords
    });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// POST /api/staff/classes/:classId/attendance/draft — save draft attendance records
app.post('/api/staff/classes/:classId/attendance/draft', requireStaffAuth, async (req, res) => {
  try {
    const cls = await resolveClassByIdOrCode(req.params.classId);
    if (!cls) return res.status(404).json({ error: 'Class not found' });

    const date = req.body?.date || new Date().toISOString().slice(0, 10);
    const records = Array.isArray(req.body?.records) ? req.body.records : [];

    for (const r of records) {
      if (!r.student_id) continue;
      const noteText = r.note || r.remark || 'Draft';

      const { data: existing } = await supabase
        .from('attendance')
        .select('id')
        .eq('student_id', r.student_id)
        .eq('date', date)
        .maybeSingle();

      if (existing?.id) {
        await supabase
          .from('attendance')
          .update({
            status: r.status || 'Present',
            arrival_time: r.arrival_time || null,
            note: noteText
          })
          .eq('id', existing.id);
      } else {
        await supabase
          .from('attendance')
          .insert({
            student_id: r.student_id,
            date,
            status: r.status || 'Present',
            arrival_time: r.arrival_time || null,
            note: noteText
          });
      }
    }

    res.json({ ok: true, mode: 'draft', date, count: records.length });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// POST /api/staff/classes/:classId/attendance/submit — submit attendance register
app.post('/api/staff/classes/:classId/attendance/submit', requireStaffAuth, async (req, res) => {
  try {
    const cls = await resolveClassByIdOrCode(req.params.classId);
    if (!cls) return res.status(404).json({ error: 'Class not found' });

    const date = req.body?.date || new Date().toISOString().slice(0, 10);
    const records = Array.isArray(req.body?.records) ? req.body.records : [];

    for (const r of records) {
      if (!r.student_id) continue;
      const noteText = r.note || r.remark || `Submitted by ${req.staff.full_name}`;

      const { data: existing } = await supabase
        .from('attendance')
        .select('id')
        .eq('student_id', r.student_id)
        .eq('date', date)
        .maybeSingle();

      if (existing?.id) {
        await supabase
          .from('attendance')
          .update({
            status: r.status || 'Present',
            arrival_time: r.arrival_time || null,
            note: noteText
          })
          .eq('id', existing.id);
      } else {
        await supabase
          .from('attendance')
          .insert({
            student_id: r.student_id,
            date,
            status: r.status || 'Present',
            arrival_time: r.arrival_time || null,
            note: noteText
          });
      }
    }

    res.json({ ok: true, mode: 'submitted', date, count: records.length });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/attendance/history — attendance history table across teacher's classes
app.get('/api/staff/attendance/history', requireStaffAuth, async (req, res) => {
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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// STAFF PORTAL — ASSIGNMENTS ENDPOINTS
// ============================================================

// GET /api/staff/assignments — list of assignments for this teacher's assigned classes
app.get('/api/staff/assignments', requireStaffAuth, async (req, res) => {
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
    res.status(err.status || 500).json({ error: err.message });
  }
});

// POST /api/staff/assignments — create/draft/publish assignment rows
app.post('/api/staff/assignments', requireStaffAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const targetClassCode = body.class_code || body.class || null;

    let studentIds = [];
    if (body.student_id) {
      studentIds = [body.student_id];
    } else if (targetClassCode) {
      const { data: classStudents } = await supabase
        .from('students')
        .select('id')
        .ilike('class', String(targetClassCode).trim());
      studentIds = (classStudents || []).map(s => s.id);
    }

    if (studentIds.length === 0) {
      return res.status(400).json({ error: 'Target student_id or class with students is required' });
    }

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

    const { data, error } = await supabase
      .from('assignments')
      .insert(inserts)
      .select();

    if (error) throw error;
    res.status(201).json(data.length === 1 ? data[0] : data);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/assignments/:id/submissions — assignment detail & student submission status
app.get('/api/staff/assignments/:id/submissions', requireStaffAuth, async (req, res) => {
  try {
    const { data: assignment, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('id', req.params.id)
      .maybeSingle();

    if (error) throw error;
    if (!assignment) return res.status(404).json({ error: 'Assignment not found' });

    const { data: student } = await supabase
      .from('students')
      .select('id, full_name, admission_no, class')
      .eq('id', assignment.student_id)
      .maybeSingle();

    const studentsList = student
      ? [{
          id: student.id,
          full_name: student.full_name,
          admission_no: student.admission_no,
          class: student.class,
          submission_status: assignment.status || 'Pending',
          score: assignment.score || null,
          feedback: assignment.feedback || null
        }]
      : [];

    const stats = {
      submitted: studentsList.filter(s => s.submission_status === 'Submitted').length,
      reviewed: studentsList.filter(s => s.submission_status === 'Reviewed').length,
      pending: studentsList.filter(s => s.submission_status === 'Pending' || s.submission_status === 'Overdue').length
    };

    res.json({ assignment, students: studentsList, stats });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// POST /api/staff/assignments/:id/submissions/:studentId/review — mark & return assignment
app.post('/api/staff/assignments/:id/submissions/:studentId/review', requireStaffAuth, async (req, res) => {
  try {
    const { score, feedback } = req.body || {};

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
    if (!data) return res.status(404).json({ error: 'Assignment submission not found' });

    res.json({ ok: true, assignment: data });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// STAFF PORTAL — LESSON NOTES ENDPOINTS
// ============================================================

const memoryLessonNotes = [];

// GET /api/staff/lesson-notes — list lesson notes
app.get('/api/staff/lesson-notes', requireStaffAuth, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('lesson_notes')
      .select('*')
      .eq('staff_id', req.staff.id)
      .order('created_at', { ascending: false });

    if (!error && Array.isArray(data)) {
      return res.json(data);
    }

    const mine = memoryLessonNotes.filter(n => n.staff_id === req.staff.id);
    res.json(mine);
  } catch (_) {
    const mine = memoryLessonNotes.filter(n => n.staff_id === req.staff.id);
    res.json(mine);
  }
});

// POST /api/staff/lesson-notes — create or update lesson note
app.post('/api/staff/lesson-notes', requireStaffAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const payload = {
      staff_id: req.staff.id,
      title: body.title || 'Untitled Lesson Note',
      subject: body.subject || req.staff.department || 'General',
      class_code: body.class_code || body.class || null,
      week: body.week || null,
      content: body.content || '',
      status: body.status || 'Draft',
      updated_at: new Date().toISOString()
    };

    if (body.id) {
      const { data, error } = await supabase
        .from('lesson_notes')
        .update(payload)
        .eq('id', body.id)
        .eq('staff_id', req.staff.id)
        .select()
        .maybeSingle();

      if (!error && data) return res.json(data);
    } else {
      const { data, error } = await supabase
        .from('lesson_notes')
        .insert({ ...payload, created_at: new Date().toISOString() })
        .select()
        .maybeSingle();

      if (!error && data) return res.status(201).json(data);
    }

    const record = {
      id: body.id || `ln-${Date.now()}`,
      ...payload,
      created_at: body.created_at || new Date().toISOString()
    };
    const idx = memoryLessonNotes.findIndex(item => item.id === record.id && item.staff_id === req.staff.id);
    if (idx >= 0) memoryLessonNotes[idx] = record;
    else memoryLessonNotes.unshift(record);

    res.status(body.id ? 200 : 201).json(record);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// 404 + ERROR HANDLERS
// ============================================================
app.use((req, res) => {
  res.status(404).json({ error: 'Endpoint not found' });
});

app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

// ============================================================
// START SERVER — bind 0.0.0.0 for Render
// ============================================================
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Saint Academy API running on port ${PORT}`);
});