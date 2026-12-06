// Saint Academy — Parent Portal API Server
// Single-file Express server for Render deployment
// Database: Supabase (PostgreSQL) — service_role key, bypasses RLS

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();

// ============================================================
// CORS — locked to your Vercel client (set CLIENT_URL in Render)
// ============================================================
app.use(cors({
  origin: process.env.CLIENT_URL || '*',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

app.use(express.json({ limit: '10mb' }));

// ============================================================
// SUPABASE CLIENT (server-side — service role key)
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
// HEALTH CHECK — Render readiness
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
// AUTH MIDDLEWARE — verifies Supabase JWT from client
// ============================================================
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or invalid authorization header' });
  }

  const token = authHeader.split(' ')[1];
  const { data: { user }, error } = await supabase.auth.getUser(token);

  if (error || !user) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  req.authUser = user;
  next();
}

// ============================================================
// HELPERS — parent + ownership verification
// ============================================================

// Fetch parent record tied to the authenticated auth.users.id
async function getParentRecord(authUserId) {
  const { data, error } = await supabase
    .from('parents')
    .select('*')
    .eq('auth_user_id', authUserId)
    .single();

  if (error || !data) throw new Error('Parent record not found for this account');
  return data;
}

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

// School identity — consumed by index.html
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
app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    res.json(parent);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// PATCH /api/me — update parent profile
app.patch('/api/me', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);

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
      .eq('id', parent.id)
      .select()
      .single();

    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — LINKED CHILDREN
// ============================================================

// GET /api/children — all linked students
app.get('/api/children', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);

    const { data: children, error } = await supabase
      .from('students')
      .select('*')
      .eq('parent_id', parent.id)
      .order('full_name', { ascending: true });

    if (error) throw error;
    res.json(children);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// GET /api/children/:studentId — single student detail
app.get('/api/children/:studentId', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    const student = await assertStudentOwnership(parent.id, req.params.studentId);
    res.json(student);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

// ============================================================
// AUTHENTICATED — ACADEMIC RESULTS
// ============================================================

// GET /api/children/:studentId/academics
// Returns published results only, joined with subject names
app.get('/api/children/:studentId/academics', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    await assertStudentOwnership(parent.id, req.params.studentId);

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

    // Optionally group by session/term for the client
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
// AUTHENTICATED — ATTENDANCE
// ============================================================

// GET /api/children/:studentId/attendance?session=&term=
app.get('/api/children/:studentId/attendance', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    await assertStudentOwnership(parent.id, req.params.studentId);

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
// AUTHENTICATED — FEES
// ============================================================

// GET /api/children/:studentId/fees — fee accounts + transactions
app.get('/api/children/:studentId/fees', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    await assertStudentOwnership(parent.id, req.params.studentId);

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
// AUTHENTICATED — ASSIGNMENTS
// ============================================================

// GET /api/children/:studentId/assignments
app.get('/api/children/:studentId/assignments', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);
    await assertStudentOwnership(parent.id, req.params.studentId);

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
// AUTHENTICATED — ANNOUNCEMENTS (audience-aware)
// ============================================================

app.get('/api/announcements', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);

    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', parent.id);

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

// ============================================================
// AUTHENTICATED — SCHOOL EVENTS
// ============================================================

app.get('/api/events', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);

    const { data: children, error: childErr } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', parent.id);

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
// AUTHENTICATED — FAMILY SUMMARY (optional, handy for dashboard)
// ============================================================

app.get('/api/summary', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.authUser.id);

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
      // Fees
      const { data: accounts } = await supabase
        .from('fee_accounts')
        .select('total_fee, amount_paid, student_id')
        .in('student_id', childIds);

      (accounts || []).forEach(a => {
        totalAssessed += a.total_fee || 0;
        totalPaid += a.amount_paid || 0;
        outstanding += Math.max(0, (a.total_fee || 0) - (a.amount_paid || 0));
      });

      // Assignments
      const { data: asg } = await supabase
        .from('assignments')
        .select('status')
        .in('student_id', childIds);
      pendingAssignments = (asg || []).filter(a => a.status === 'Pending' || a.status === 'Overdue').length;

      // Attendance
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