// Saint Academy — API Server
// Single-file Express server for Render deployment
// Database: Supabase (PostgreSQL) — service_role key, bypasses RLS

require('dotenv').config();
const express = require('express');
const cors = require('cors');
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
// HELPERS — RECORD FETCHERS
// ============================================================

// Fetch parent record tied to auth.users.id (returns null if not a parent)
async function findParentByAuthUserId(authUserId) {
  const { data, error } = await supabase
    .from('parents')
    .select('*')
    .eq('auth_user_id', authUserId)
    .maybeSingle();

  if (error) throw error;
  return data;
}

// Fetch staff record tied to auth.users.id (returns null if not a staff member)
async function findStaffByAuthUserId(authUserId) {
  const { data, error } = await supabase
    .from('staff')
    .select('*')
    .eq('auth_user_id', authUserId)
    .maybeSingle();

  if (error) throw error;
  return data;
}

async function getParentRecord(authUserId) {
  const parent = await findParentByAuthUserId(authUserId);
  if (!parent) {
    const e = new Error('Parent access only: no parent profile is linked to this account');
    e.status = 403;
    throw e;
  }
  return parent;
}

async function getStaffRecord(authUserId) {
  const staff = await findStaffByAuthUserId(authUserId);
  if (!staff) {
    const e = new Error('Staff access only: parents or unlinked accounts cannot access the Staff Portal');
    e.status = 403;
    throw e;
  }
  if (staff.status && staff.status.toLowerCase() !== 'active') {
    const e = new Error(`Staff account is currently ${staff.status}. Contact school administration.`);
    e.status = 403;
    throw e;
  }
  return staff;
}

// ============================================================
// AUTH MIDDLEWARE — STRICT PORTAL SEPARATION
// ============================================================

async function verifyBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    const e = new Error('Missing or invalid authorization header');
    e.status = 401;
    throw e;
  }

  const token = authHeader.split(' ')[1];
  const { data: { user }, error } = await supabase.auth.getUser(token);

  if (error || !user) {
    const e = new Error('Invalid or expired token');
    e.status = 401;
    throw e;
  }

  return user;
}

// Parent-only middleware: rejects staff-only accounts and unlinked users
async function requireParentAuth(req, res, next) {
  try {
    const user = await verifyBearerToken(req);
    const parent = await getParentRecord(user.id);
    req.authUser = user;
    req.parent = parent;
    next();
  } catch (err) {
    res.status(err.status || 401).json({ error: err.message });
  }
}

// Staff-only middleware: rejects parent accounts and unlinked users
async function requireStaffAuth(req, res, next) {
  try {
    const user = await verifyBearerToken(req);
    const staff = await getStaffRecord(user.id);
    req.authUser = user;
    req.staff = staff;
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

// Verify a student belongs to this parent; returns the student or throws 404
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

// Audience filter for announcements: parents see only what applies to their children
function buildAudienceFilter(children) {
  const classes = [...new Set(children.map(c => `class:${c.class}`))];
  const levels = [...new Set(children.map(c => `level:${c.level}`))];
  return ['all', ...levels, ...classes];
}

// ============================================================
// PUBLIC ROUTES
// ============================================================

// School identity — consumed by index.html and login pages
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
// AUTHENTICATED — PARENT PROFILE
// ============================================================

// GET /api/me — parent's own profile
app.get('/api/me', requireParentAuth, async (req, res) => {
  res.json(req.parent);
});

// PATCH /api/me — update parent profile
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

    const { data, error } = await supabase
      .from('parents')
      .update(updates)
      .eq('id', req.parent.id)
      .select()
      .single();

    if (error) throw error;
    res.json(data);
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
// STAFF PORTAL — ENDPOINTS (STAFF TABLE ENFORCED)
// ============================================================

// Map a Staff ID to an email ONLY for active staff accounts
app.post('/api/staff/resolve', async (req, res) => {
  try {
    const { staff_id } = req.body || {};
    if (!staff_id) {
      return res.status(400).json({ error: 'staff_id is required' });
    }

    const { data, error } = await supabase
      .from('staff')
      .select('email, status')
      .eq('staff_id', staff_id.trim())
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
    res.json(data);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/classes — all classes assigned to this staff member
app.get('/api/staff/classes', requireStaffAuth, async (req, res) => {
  try {
    const staff = req.staff;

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
      .eq('staff_id', staff.id);

    if (error) throw error;

    const classIds = [...new Set((assignments || []).map(a => a.class_id).filter(Boolean))];

    const studentCounts = {};
    if (classIds.length > 0) {
      const { data: studentRows, error: countErr } = await supabase
        .from('students')
        .select('class_id')
        .in('class_id', classIds);

      if (countErr) throw countErr;

      (studentRows || []).forEach(s => {
        studentCounts[s.class_id] = (studentCounts[s.class_id] || 0) + 1;
      });
    }

    const result = (assignments || []).map(a => ({
      class_id: a.class_id,
      class_code: a.classes?.class_code || '—',
      class_name: a.classes?.class_name || '—',
      level: a.classes?.level || '',
      arm: a.classes?.arm || '',
      subject: a.subject || null,
      student_count: studentCounts[a.class_id] || 0,
      is_form_class: a.assignment_type === 'form_teacher',
      assignment_type: a.assignment_type || 'subject_teacher'
    }));

    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/staff/subjects — subjects assigned to this staff member with their classes
app.get('/api/staff/subjects', requireStaffAuth, async (req, res) => {
  try {
    const staff = req.staff;

    const { data: assignments, error } = await supabase
      .from('staff_assignments')
      .select(`
        subject,
        class_id,
        classes:class_id (
          id, class_code, class_name, level, arm
        )
      `)
      .eq('staff_id', staff.id)
      .not('subject', 'is', null);

    if (error) throw error;

    const subjectMap = {};

    for (const a of assignments || []) {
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
        const { count } = await supabase
          .from('students')
          .select('id', { count: 'exact', head: true })
          .eq('class_id', a.class_id);

        subjectMap[key].classes.push({
          class_id: a.class_id,
          class_code: a.classes.class_code,
          class_name: a.classes.class_name,
          level: a.classes.level,
          arm: a.classes.arm,
          student_count: count || 0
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

    const { data: assignments, error: aErr } = await supabase
      .from('staff_assignments')
      .select('class_id, subject')
      .eq('staff_id', staff.id);

    if (aErr) throw aErr;

    const classIds = [...new Set((assignments || []).map(a => a.class_id).filter(Boolean))];
    const subjects = [...new Set((assignments || []).map(a => a.subject).filter(Boolean))];

    let studentsCount = 0;
    if (classIds.length > 0) {
      const { count } = await supabase
        .from('students')
        .select('id', { count: 'exact', head: true })
        .in('class_id', classIds);
      studentsCount = count || 0;
    }

    let pendingAssignments = 0;
    let pendingResults = 0;
    if (classIds.length > 0) {
      const { count: asgCount } = await supabase
        .from('assignments')
        .select('id', { count: 'exact', head: true })
        .in('class_id', classIds)
        .eq('status', 'Submitted');
      pendingAssignments = asgCount || 0;

      const { count: resCount } = await supabase
        .from('academic_results')
        .select('id', { count: 'exact', head: true })
        .in('class_id', classIds)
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
          .eq('class_id', formClassRow.id)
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