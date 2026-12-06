// Saint Academy — Parent Portal API Server
// Single-file Express server for Render deployment
// Database: Supabase (PostgreSQL)

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();

// ============================================================
// MIDDLEWARE
// ============================================================
app.use(cors({
  origin: process.env.CLIENT_URL || '*',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

app.use(express.json({ limit: '10mb' }));

// ============================================================
// SUPABASE CLIENT (SERVER-SIDE — uses service role key)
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
// HEALTH CHECK (Render uses this to verify readiness)
// ============================================================
app.get('/health', async (req, res) => {
  try {
    // Verify database connection is ready
    const { error } = await supabase.from('parents').select('id', { count: 'exact', head: true });
    if (error) throw error;
    res.status(200).json({ status: 'ok', school: 'Saint Academy', timestamp: new Date().toISOString() });
  } catch (err) {
    res.status(503).json({ status: 'unavailable', error: err.message });
  }
});

// ============================================================
// AUTH MIDDLEWARE — verifies Supabase JWT from Authorization header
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

  req.parentUser = user;
  next();
}

// ============================================================
// UTILITY: Get parent record by auth user ID
// ============================================================
async function getParentRecord(authUserId) {
  const { data, error } = await supabase
    .from('parents')
    .select('*')
    .eq('auth_user_id', authUserId)
    .single();

  if (error) throw error;
  return data;
}

// ============================================================
// API ROUTES
// ============================================================

// --- PUBLIC: School info ---
app.get('/api/school', (req, res) => {
  res.json({
    name: 'Saint Academy',
    address: '123 Education Avenue, Lagos, Nigeria',
    phone: '+234 800 000 0000',
    email: 'info@saintacademy.edu.ng',
    session: '2026/2027'
  });
});

// --- AUTHENTICATED: Parent profile ---
app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);
    res.json(parent);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Linked children ---
app.get('/api/children', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    const { data: children, error } = await supabase
      .from('students')
      .select('*')
      .eq('parent_id', parent.id)
      .order('full_name');

    if (error) throw error;
    res.json(children);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Single child detail ---
app.get('/api/children/:studentId', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    const { data: child, error } = await supabase
      .from('students')
      .select('*')
      .eq('id', req.params.studentId)
      .eq('parent_id', parent.id)
      .single();

    if (error || !child) {
      return res.status(404).json({ error: 'Student not found or not linked to your account' });
    }
    res.json(child);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Academic records for a child ---
app.get('/api/children/:studentId/academics', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    // Verify the student belongs to this parent
    const { data: student } = await supabase
      .from('students')
      .select('id')
      .eq('id', req.params.studentId)
      .eq('parent_id', parent.id)
      .single();

    if (!student) {
      return res.status(404).json({ error: 'Student not found or not linked to your account' });
    }

    const { data: results, error } = await supabase
      .from('academic_results')
      .select('*, subjects(name)')
      .eq('student_id', req.params.studentId)
      .order('session', { ascending: false })
      .order('term', { ascending: false });

    if (error) throw error;
    res.json(results);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Attendance for a child ---
app.get('/api/children/:studentId/attendance', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    const { data: student } = await supabase
      .from('students')
      .select('id')
      .eq('id', req.params.studentId)
      .eq('parent_id', parent.id)
      .single();

    if (!student) {
      return res.status(404).json({ error: 'Student not found or not linked to your account' });
    }

    const { data: records, error } = await supabase
      .from('attendance')
      .select('*')
      .eq('student_id', req.params.studentId)
      .order('date', { ascending: false })
      .limit(200);

    if (error) throw error;
    res.json(records);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Fee summary for a child ---
app.get('/api/children/:studentId/fees', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    const { data: student } = await supabase
      .from('students')
      .select('id')
      .eq('id', req.params.studentId)
      .eq('parent_id', parent.id)
      .single();

    if (!student) {
      return res.status(404).json({ error: 'Student not found or not linked to your account' });
    }

    const { data: fees, error } = await supabase
      .from('fee_accounts')
      .select('*, fee_transactions(*)')
      .eq('student_id', req.params.studentId)
      .order('session', { ascending: false });

    if (error) throw error;
    res.json(fees);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Assignments for a child ---
app.get('/api/children/:studentId/assignments', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    const { data: student } = await supabase
      .from('students')
      .select('id')
      .eq('id', req.params.studentId)
      .eq('parent_id', parent.id)
      .single();

    if (!student) {
      return res.status(404).json({ error: 'Student not found or not linked to your account' });
    }

    const { data: assignments, error } = await supabase
      .from('assignments')
      .select('*')
      .eq('student_id', req.params.studentId)
      .order('due_date', { ascending: true });

    if (error) throw error;
    res.json(assignments);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Announcements for this parent ---
app.get('/api/announcements', requireAuth, async (req, res) => {
  try {
    const parent = await getParentRecord(req.parentUser.id);

    // Get children classes to filter audience-targeted announcements
    const { data: children } = await supabase
      .from('students')
      .select('class, level')
      .eq('parent_id', parent.id);

    const classList = children.map(c => c.class);
    const levelList = [...new Set(children.map(c => c.level))];

    const { data: announcements, error } = await supabase
      .from('announcements')
      .select('*')
      .or(`audience.eq.all,audience.eq.level:${levelList.join(',level:')},audience.in.(${classList.map(c => `class:${c}`).join(',')})`)
      .order('published_at', { ascending: false });

    if (error) throw error;
    res.json(announcements);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Calendar events ---
app.get('/api/events', requireAuth, async (req, res) => {
  try {
    const { data: events, error } = await supabase
      .from('school_events')
      .select('*')
      .order('event_date', { ascending: true });

    if (error) throw error;
    res.json(events);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- AUTHENTICATED: Update parent profile ---
app.patch('/api/me', requireAuth, async (req, res) => {
  try {
    const allowed = ['title', 'full_name', 'gender', 'dob', 'relationship', 'occupation', 'address', 'primary_phone', 'alt_phone', 'whatsapp'];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }

    const { data, error } = await supabase
      .from('parents')
      .update(updates)
      .eq('auth_user_id', req.parentUser.id)
      .select()
      .single();

    if (error) throw error;
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
// 404 HANDLER
// ============================================================
app.use((req, res) => {
  res.status(404).json({ error: 'Endpoint not found' });
});

// ============================================================
// ERROR HANDLER
// ============================================================
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ============================================================
// START SERVER (Render requires 0.0.0.0 binding)
// ============================================================
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Saint Academy API running on port ${PORT}`);
});