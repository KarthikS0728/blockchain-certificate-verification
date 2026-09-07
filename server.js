import express from 'express';
import cors from 'cors';
import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';

const app = express();
const PORT = process.env.PORT || 5000;

// Environment variables
const SUPABASE_URL = process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '';
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || process.env.VITE_SUPABASE_ANON_KEY || '';
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || process.env.FRONTEND_URL || 'https://chaincert-frontend.vercel.app';

// ============================================================
// CORS CONFIGURATION
// ============================================================
// Allows requests from the Vercel frontend domain, localhost for development, or wildcard if specified
const corsOptions = {
  origin: (origin, callback) => {
    // Allow server-to-server or curl requests (no origin)
    if (!origin) return callback(null, true);
    if (ALLOWED_ORIGIN === '*' || origin === ALLOWED_ORIGIN || origin.includes('localhost') || origin.includes('127.0.0.1')) {
      return callback(null, true);
    }
    // Allow vercel preview and production subdomains if allowed origin is vercel
    if (ALLOWED_ORIGIN.includes('vercel.app') && origin.endsWith('.vercel.app')) {
      return callback(null, true);
    }
    return callback(new Error(`CORS blocked for origin: ${origin}`));
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'apikey', 'X-Client-Info'],
  credentials: true,
};

app.use(cors(corsOptions));
app.use(express.json({ limit: '15mb' }));

// Healthcheck endpoints
app.get(['/', '/health'], (req, res) => {
  res.json({
    status: 'ok',
    service: 'ChainCert Backend API',
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

// Crypto helper
function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function generateCertId() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const segment = () => Array.from({ length: 4 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  return `CERT-${segment()}-${segment()}`;
}

function generateDraftId() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const segment = () => Array.from({ length: 4 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
  return `DRAFT-${segment()}-${segment()}`;
}

// Supabase client initialization
const supabase = SUPABASE_URL && (SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY)
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY)
  : null;

// Auth helper
async function getUserFromRequest(req) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.replace('Bearer ', '');
  if (token === SUPABASE_ANON_KEY) return null;

  try {
    const userClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: { user }, error } = await userClient.auth.getUser();
    if (error || !user) return null;

    const { data: profile } = await supabase
      .from('users')
      .select('*')
      .eq('id', user.id)
      .maybeSingle();

    return { user, profile };
  } catch {
    return null;
  }
}

// Blockchain helpers
async function getLatestBlockHash() {
  const { data } = await supabase
    .from('blocks')
    .select('block_hash, block_index')
    .order('block_index', { ascending: false })
    .limit(1)
    .maybeSingle();
  if (data) return { hash: data.block_hash, index: data.block_index };
  return { hash: '0x0000000000000000000000000000000000000000000000000000000000000000', index: -1 };
}

async function createBlock(certificateId, certificateHash) {
  const { hash: previousBlockHash, index: prevIndex } = await getLatestBlockHash();
  const blockIndex = prevIndex + 1;
  const timestamp = new Date().toISOString();
  const blockHash = sha256Hex(certificateId + certificateHash + previousBlockHash + timestamp);

  const { error } = await supabase.from('blocks').insert({
    block_index: blockIndex,
    certificate_id: certificateId,
    certificate_hash: certificateHash,
    previous_block_hash: previousBlockHash,
    timestamp,
    block_hash: blockHash,
  });
  if (error) throw new Error(`Failed to create block: ${error.message}`);
  return { blockHash, blockIndex, previousBlockHash, timestamp };
}

// Router
const router = express.Router();

// Fallback proxy to Supabase Edge Function if edge function URL exists and service role key is absent
const edgeFunctionUrl = `${SUPABASE_URL}/functions/v1/cert-api`;

// If running in proxy mode (when SUPABASE_SERVICE_ROLE_KEY is not directly in Render)
const isProxyMode = !SUPABASE_SERVICE_ROLE_KEY && Boolean(SUPABASE_URL);

if (isProxyMode) {
  console.log(`[ChainCert Server] Running in Edge Gateway Proxy mode -> ${edgeFunctionUrl}`);
  router.use(async (req, res) => {
    try {
      const targetUrl = `${edgeFunctionUrl}${req.path}${req.url.includes('?') ? '?' + req.url.split('?')[1] : ''}`;
      const headers = { ...req.headers };
      delete headers['host'];
      delete headers['content-length'];

      const fetchOptions = {
        method: req.method,
        headers,
      };

      if (['POST', 'PUT', 'PATCH'].includes(req.method) && req.body) {
        fetchOptions.body = JSON.stringify(req.body);
        fetchOptions.headers['content-type'] = 'application/json';
      }

      const response = await fetch(targetUrl, fetchOptions);
      const data = await response.text();
      res.status(response.status);
      res.set('content-type', response.headers.get('content-type') || 'application/json');
      res.send(data);
    } catch (err) {
      res.status(500).json({ error: `Backend proxy error: ${err.message}` });
    }
  });
} else {
  // Direct standalone implementation
  router.post('/auth/register', async (req, res) => {
    try {
      const { email, password, fullName, role } = req.body;
      if (!email || !password || !fullName || !role) return res.status(400).json({ error: 'Missing required fields' });
      const { data: authData, error: authError } = await supabase.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
      });
      if (authError) return res.status(400).json({ error: authError.message });

      const status = 'pending';
      const { error: profileError } = await supabase.from('users').insert({
        id: authData.user.id,
        email,
        full_name: fullName,
        role,
        status,
      });
      if (profileError) {
        await supabase.auth.admin.deleteUser(authData.user.id);
        return res.status(500).json({ error: 'Failed to create user profile' });
      }
      res.json({ message: 'Account created. An admin must approve your registration before you can log in.', requiresApproval: true });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.post('/auth/login', async (req, res) => {
    try {
      const { email, password } = req.body;
      if (!email || !password) return res.status(400).json({ error: 'Email and password are required' });
      const userClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
      const { data: signInData, error: signInError } = await userClient.auth.signInWithPassword({ email, password });
      if (signInError || !signInData.user) return res.status(401).json({ error: 'Invalid email or password' });

      const { data: profile } = await supabase.from('users').select('*').eq('id', signInData.user.id).maybeSingle();
      if (!profile) return res.status(403).json({ error: 'Profile not found' });
      if (profile.status === 'pending') return res.status(403).json({ error: 'Your account is pending admin approval.' });
      if (profile.status === 'rejected') return res.status(403).json({ error: 'Your account has been rejected.' });

      res.json({
        token: signInData.session.access_token,
        user: { id: profile.id, email: profile.email, fullName: profile.full_name, role: profile.role, status: profile.status },
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Verification & public certificates
  router.post('/certificates/verify', async (req, res) => {
    try {
      const { certificateId, fileContent } = req.body;
      if (!certificateId) return res.status(400).json({ error: 'certificateId is required' });

      const { data: cert } = await supabase.from('certificates').select('*').eq('certificate_id', certificateId).maybeSingle();
      if (!cert) return res.json({ result: 'not_found', certificateId, certificate: null, block: null, chainValid: false });

      const { data: block } = await supabase.from('blocks').select('*').eq('certificate_id', certificateId).order('block_index', { ascending: false }).limit(1).maybeSingle();

      let chainValid = false;
      if (block) {
        const recomputed = sha256Hex(block.certificate_id + block.certificate_hash + block.previous_block_hash + block.timestamp);
        chainValid = recomputed === block.block_hash;
        if (!chainValid && block.timestamp) {
          const isoTs = new Date(block.timestamp).toISOString();
          const altRecomputed = sha256Hex(block.certificate_id + block.certificate_hash + block.previous_block_hash + isoTs);
          if (altRecomputed === block.block_hash) chainValid = true;
        }
      }

      let computedHash = null;
      let result = 'valid';
      if (fileContent) {
        computedHash = sha256Hex(fileContent);
        if (computedHash !== cert.certificate_hash) result = 'tampered';
        else result = chainValid ? 'valid' : 'tampered';
      } else {
        result = chainValid ? 'valid' : 'tampered';
      }

      res.json({
        result,
        certificateId,
        certificate: cert,
        block,
        computedHash,
        storedHash: cert.certificate_hash,
        chainValid,
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Paginated certificates
  router.get('/certificates', async (req, res) => {
    try {
      const page = parseInt(req.query.page) || 1;
      const limit = parseInt(req.query.limit) || 10;
      const search = req.query.search || '';
      const offset = (page - 1) * limit;

      let query = supabase.from('certificates').select('*', { count: 'exact' }).order('created_at', { ascending: false }).range(offset, offset + limit - 1);
      if (search) {
        const clean = String(search).replace(/[%_,()'"\\]/g, '').trim();
        if (clean) query = query.or(`institution.ilike.%${clean}%,student_name.ilike.%${clean}%,certificate_id.ilike.%${clean}%`);
      }

      const { data: certificates, count, error } = await query;
      if (error) throw new Error(error.message);

      const certIds = (certificates || []).map((c) => c.certificate_id);
      let blocksMap = {};
      if (certIds.length > 0) {
        const { data: blocks } = await supabase.from('blocks').select('*').in('certificate_id', certIds).order('block_index', { ascending: false });
        for (const b of blocks || []) {
          if (!blocksMap[b.certificate_id]) blocksMap[b.certificate_id] = b;
        }
      }

      res.json({
        certificates: (certificates || []).map((c) => ({ ...c, block: blocksMap[c.certificate_id] || null })),
        total: count || 0,
        page,
        limit,
        totalPages: Math.ceil((count || 0) / limit),
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Stats
  router.get('/stats', async (req, res) => {
    try {
      const [certs, blocks, verifs, users, drafts] = await Promise.all([
        supabase.from('certificates').select('id, status', { count: 'exact' }),
        supabase.from('blocks').select('id', { count: 'exact' }),
        supabase.from('verification_logs').select('id, result', { count: 'exact' }),
        supabase.from('users').select('id, status', { count: 'exact' }).eq('status', 'pending'),
        supabase.from('certificate_drafts').select('id, status', { count: 'exact' }).eq('status', 'submitted'),
      ]);

      res.json({
        totalIssued: certs.count || 0,
        totalVerified: (verifs.data || []).filter((v) => v.result === 'valid').length,
        totalTampered: (verifs.data || []).filter((v) => v.result === 'tampered' || v.result === 'invalid').length,
        totalBlocks: blocks.count || 0,
        totalVerifications: verifs.count || 0,
        pendingUsers: users.count || 0,
        pendingDrafts: drafts.count || 0,
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  // Admin routes
  router.get('/admin/users', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { data: users, error } = await supabase.from('users').select('*').order('created_at', { ascending: false });
    if (error) return res.status(500).json({ error: error.message });
    res.json({ users });
  });

  router.post('/admin/users/:id/approve', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { id } = req.params;
    const { data, error } = await supabase.from('users').update({ status: 'approved', approved_by: auth.user.id, approved_at: new Date().toISOString() }).eq('id', id).select().single();
    if (error) return res.status(500).json({ error: error.message });
    res.json({ user: data, message: 'User approved' });
  });

  router.post('/admin/users/:id/reject', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { id } = req.params;
    const { data, error } = await supabase.from('users').update({ status: 'rejected', approved_by: auth.user.id, approved_at: new Date().toISOString() }).eq('id', id).select().single();
    if (error) return res.status(500).json({ error: error.message });
    res.json({ user: data, message: 'User rejected' });
  });

  router.get('/admin/certificates/pending', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { data: drafts, error } = await supabase.from('certificate_drafts').select('*').eq('status', 'submitted').order('created_at', { ascending: false });
    if (error) return res.status(500).json({ error: error.message });
    res.json({ drafts });
  });

  router.post('/admin/certificates/:id/approve', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { id } = req.params;
    const { data: draft } = await supabase.from('certificate_drafts').select('*').eq('draft_id', id).maybeSingle();
    if (!draft) return res.status(404).json({ error: 'Draft not found' });

    const certificateHash = sha256Hex(draft.file_content || '');
    const certId = generateCertId();
    const block = await createBlock(certId, certificateHash);

    let ownerId = null;
    if (draft.student_email) {
      const { data: studentUser } = await supabase.from('users').select('id').eq('email', draft.student_email).maybeSingle();
      if (studentUser) ownerId = studentUser.id;
    }

    const { data: cert } = await supabase.from('certificates').insert({
      certificate_id: certId,
      student_name: draft.student_name,
      course: draft.course,
      institution: draft.institution,
      issue_date: draft.issue_date,
      certificate_hash: certificateHash,
      file_name: draft.file_name,
      file_type: draft.file_type,
      file_size: draft.file_size,
      status: 'issued',
      owner_id: ownerId,
      draft_id: draft.id,
    }).select().single();

    const { data: updatedDraft } = await supabase.from('certificate_drafts').update({
      status: 'approved',
      certificate_id: certId,
      reviewed_by: auth.user.id,
      reviewed_at: new Date().toISOString(),
    }).eq('id', draft.id).select().single();

    res.json({ message: 'Certificate approved and issued', draft: updatedDraft, certificate: cert, block });
  });

  router.post('/admin/certificates/:id/reject', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { id } = req.params;
    const { data, error } = await supabase.from('certificate_drafts').update({
      status: 'rejected',
      rejection_reason: req.body.reason || 'Rejected by admin',
      reviewed_by: auth.user.id,
      reviewed_at: new Date().toISOString(),
    }).eq('draft_id', id).select().single();
    if (error) return res.status(500).json({ error: error.message });
    res.json({ draft: data, message: 'Draft rejected' });
  });

  // Teacher routes
  router.post('/teacher/certificates/draft', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'teacher') return res.status(403).json({ error: 'Access denied' });
    const { draftId, studentName, course, institution, issueDate, studentEmail, fileContent, fileName, fileType, fileSize, submit } = req.body;
    const status = submit ? 'submitted' : 'draft';

    if (draftId) {
      const { data, error } = await supabase.from('certificate_drafts').update({
        student_name: studentName,
        course,
        institution,
        issue_date: issueDate,
        student_email: studentEmail,
        file_content: fileContent,
        file_name: fileName,
        file_type: fileType,
        file_size: fileSize,
        status,
      }).eq('draft_id', draftId).eq('teacher_id', auth.user.id).select().single();
      if (error) return res.status(500).json({ error: error.message });
      return res.json({ draft: data, message: submit ? 'Draft submitted' : 'Draft saved' });
    }

    const newDraftId = generateDraftId();
    const { data, error } = await supabase.from('certificate_drafts').insert({
      draft_id: newDraftId,
      teacher_id: auth.user.id,
      student_name: studentName,
      course,
      institution,
      issue_date: issueDate,
      student_email: studentEmail,
      file_content: fileContent,
      file_name: fileName,
      file_type: fileType,
      file_size: fileSize,
      status,
    }).select().single();
    if (error) return res.status(500).json({ error: error.message });
    res.json({ draft: data, message: submit ? 'Draft submitted' : 'Draft saved' });
  });

  router.get('/teacher/certificates', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'teacher') return res.status(403).json({ error: 'Access denied' });
    const { data: drafts, error } = await supabase.from('certificate_drafts').select('*').eq('teacher_id', auth.user.id).order('created_at', { ascending: false });
    if (error) return res.status(500).json({ error: error.message });
    res.json({ drafts });
  });

  // Student routes
  router.get('/student/certificates', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'student') return res.status(403).json({ error: 'Access denied' });
    const { data: certificates, error } = await supabase.from('certificates').select('*').eq('owner_id', auth.user.id).order('created_at', { ascending: false });
    if (error) return res.status(500).json({ error: error.message });
    res.json({ certificates });
  });

  // Direct issue by admin
  router.post('/certificates/issue', async (req, res) => {
    const auth = await getUserFromRequest(req);
    if (!auth?.profile || auth.profile.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
    const { studentName, course, institution, issueDate, certificateId, fileContent, fileName, fileType, fileSize } = req.body;
    const certId = certificateId || generateCertId();
    const certificateHash = sha256Hex(fileContent);
    const block = await createBlock(certId, certificateHash);

    const { data: cert, error } = await supabase.from('certificates').insert({
      certificate_id: certId,
      student_name: studentName,
      course,
      institution,
      issue_date: issueDate,
      certificate_hash: certificateHash,
      file_name: fileName,
      file_type: fileType,
      file_size: fileSize,
      status: 'issued',
    }).select().single();
    if (error) return res.status(500).json({ error: error.message });

    res.json({ certificateId: certId, hash: certificateHash, blockHash: block.blockHash, blockIndex: block.blockIndex, previousBlockHash: block.previousBlockHash, txTimestamp: block.timestamp, certificate: cert });
  });
}

// Support both direct routes (e.g. /auth/login) and prefixed routes (e.g. /api/auth/login or /cert-api/auth/login)
app.use(['/', '/api', '/cert-api'], router);

app.listen(PORT, () => {
  console.log(`[ChainCert Server] Standalone backend listening on port ${PORT}`);
  console.log(`[ChainCert Server] Allowed CORS Origin: ${ALLOWED_ORIGIN}`);
});
