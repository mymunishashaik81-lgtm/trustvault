require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10*1024*1024 } });

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const JWT = process.env.JWT_SECRET || 'trustvault-secret-change-me';

// --- AUTH MIDDLEWARE ---
function auth(req, res, next){
  const h = req.headers.authorization;
  if(!h) return res.status(401).json({error:'Login required'});
  try{ req.user = jwt.verify(h.split(' ')[1], JWT); next(); }
  catch{ return res.status(401).json({error:'Invalid token'}); }
}

// --- AUDIT HELPER - G5: exactly 1 entry per action, no edit/delete API ---
async function audit(actor_id, actor_email, action, document_id, details){
  await pool.query(`INSERT INTO audit_log(actor_id, actor_email, action, document_id, details) VALUES($1,$2,$3,$4,$5)`, [actor_id, actor_email, action, document_id, details||'']);
}

// --- SIGNUP / LOGIN ---
app.post('/api/signup', async (req,res)=>{
  const {email, password} = req.body;
  if(!email || !password) return res.status(400).json({error:'Email + password required'});
  const hash = await bcrypt.hash(password, 10);
  try{
    const r = await pool.query(`INSERT INTO users(email, password_hash, role) VALUES($1,$2,'user') RETURNING id, email, role`, [email, hash]);
    const token = jwt.sign({id:r.rows[0].id, email, role:'user'}, JWT);
    await audit(r.rows[0].id, email, 'signup', null, 'Account created');
    res.json({token, user:r.rows[0]});
  }catch(e){ if(e.code==='23505') return res.status(400).json({error:'Email already exists, please Login'}); res.status(500).json({error:e.message}); }
});

app.post('/api/login', async (req,res)=>{
  const {email, password} = req.body;
  const r = await pool.query(`SELECT * FROM users WHERE email=$1`, [email]);
  if(!r.rows.length) return res.status(400).json({error:'User not found, Signup first'});
  const ok = await bcrypt.compare(password, r.rows[0].password_hash);
  if(!ok) return res.status(400).json({error:'Wrong password'});
  const token = jwt.sign({id:r.rows[0].id, email, role:r.rows[0].role}, JWT);
  await audit(r.rows[0].id, email, 'login', null, 'Logged in');
  res.json({token, user:{id:r.rows[0].id, email, role:r.rows[0].role}});
});

// --- UPLOAD - G1: private by default ---
app.post('/api/upload', auth, upload.single('file'), async (req,res)=>{
  if(!req.file) return res.status(400).json({error:'No file'});
  const r = await pool.query(`INSERT INTO documents(owner_id, filename, original_name, mime_type, file_size, file_data) VALUES($1,$2,$3,$4,$5,$6) RETURNING id, original_name, created_at`, [req.user.id, req.file.originalname, req.file.originalname, req.file.mimetype, req.file.size, req.file.buffer]);
  await audit(req.user.id, req.user.email, 'upload', r.rows[0].id, `Uploaded ${req.file.originalname}`);
  res.json(r.rows[0]);
});

// --- MY DOCS - owned + shared ---
app.get('/api/my-docs', auth, async (req,res)=>{
  const owned = await pool.query(`SELECT * FROM documents WHERE owner_id=$1 ORDER BY created_at DESC`, [req.user.id]);
  const shared = await pool.query(`SELECT d.*, s.permission FROM documents d JOIN shares s ON s.document_id=d.id WHERE s.shared_with_id=$1 ORDER BY d.created_at DESC`, [req.user.id]);
  res.json({owned: owned.rows.map(d=>({...d, file_data:undefined})), shared: shared.rows.map(d=>({...d, file_data:undefined}))});
});

// --- CHECK ACCESS HELPER - G1, G2, G3 ---
async function canAccess(user, docId){
  const d = await pool.query(`SELECT * FROM documents WHERE id=$1`, [docId]);
  if(!d.rows.length) return {ok:false, code:404};
  const doc = d.rows[0];
  if(doc.owner_id === user.id) return {ok:true, doc, permission:'owner'};
  if(user.role==='admin') return {ok:true, doc, permission:'admin'};
  const s = await pool.query(`SELECT * FROM shares WHERE document_id=$1 AND shared_with_id=$2`, [docId, user.id]);
  if(!s.rows.length) return {ok:false, code:403};
  return {ok:true, doc, permission:s.rows[0].permission};
}

// --- VIEW - view permission unna vallake ---
app.get('/api/docs/:id/view', auth, async (req,res)=>{
  const {ok, code, doc, permission} = await canAccess(req.user, req.params.id);
  if(!ok) return res.status(code).json({error:'Access denied'});
  await audit(req.user.id, req.user.email, 'view', doc.id, `Viewed ${doc.original_name}`);
  res.set('Content-Type', doc.mime_type);
  res.send(doc.file_data);
});

// --- DOWNLOAD - G3: view unna vadu download cheyalenu ---
app.get('/api/docs/:id/download', auth, async (req,res)=>{
  const {ok, code, doc, permission} = await canAccess(req.user, req.params.id);
  if(!ok) return res.status(code).json({error:'Access denied'});
  if(permission==='view') return res.status(403).json({error:'View only - download not allowed'});
  await audit(req.user.id, req.user.email, 'download', doc.id, `Downloaded ${doc.original_name}`);
  res.set('Content-Disposition', `attachment; filename="${doc.original_name}"`);
  res.set('Content-Type', doc.mime_type);
  res.send(doc.file_data);
});

// --- SHARE - G4: owner only ---
app.post('/api/docs/:id/share', auth, async (req,res)=>{
  const {email, permission} = req.body;
  if(!['view','download'].includes(permission)) return res.status(400).json({error:'permission must be view/download'});
  const d = await pool.query(`SELECT * FROM documents WHERE id=$1`, [req.params.id]);
  if(!d.rows.length) return res.status(404).json({error:'Not found'});
  if(d.rows[0].owner_id !== req.user.id && req.user.role!=='admin') return res.status(403).json({error:'Only owner can share'});
  const u = await pool.query(`SELECT id FROM users WHERE email=$1`, [email]);
  if(!u.rows.length) return res.status(404).json({error:'User not found'});
  await pool.query(`INSERT INTO shares(document_id, shared_with_id, permission, granted_by) VALUES($1,$2,$3,$4) ON CONFLICT(document_id, shared_with_id) DO UPDATE SET permission=$3`, [req.params.id, u.rows[0].id, permission, req.user.id]);
  await audit(req.user.id, req.user.email, 'share', req.params.id, `Shared with ${email} as ${permission}`);
  res.json({ok:true});
});

// --- REVOKE - G2: immediate, no token left ---
app.post('/api/docs/:id/revoke', auth, async (req,res)=>{
  const {email} = req.body;
  const d = await pool.query(`SELECT * FROM documents WHERE id=$1`, [req.params.id]);
  if(!d.rows.length) return res.status(404).json({error:'Not found'});
  if(d.rows[0].owner_id !== req.user.id && req.user.role!=='admin') return res.status(403).json({error:'Only owner can revoke'});
  const u = await pool.query(`SELECT id FROM users WHERE email=$1`, [email]);
  if(!u.rows.length) return res.status(404).json({error:'User not found'});
  await pool.query(`DELETE FROM shares WHERE document_id=$1 AND shared_with_id=$2`, [req.params.id, u.rows[0].id]);
  await audit(req.user.id, req.user.email, 'revoke', req.params.id, `Revoked ${email}`);
  res.json({ok:true});
});

// --- DELETE - G4: owner only ---
app.delete('/api/docs/:id', auth, async (req,res)=>{
  const d = await pool.query(`SELECT * FROM documents WHERE id=$1`, [req.params.id]);
  if(!d.rows.length) return res.status(404).json({error:'Not found'});
  if(d.rows[0].owner_id !== req.user.id && req.user.role!=='admin') return res.status(403).json({error:'Only owner can delete'});
  await audit(req.user.id, req.user.email, 'delete', req.params.id, `Deleted ${d.rows[0].original_name}`);
  await pool.query(`DELETE FROM documents WHERE id=$1`, [req.params.id]);
  res.json({ok:true});
});

// --- AUDIT LOG - G5: owner/admin only, NO edit/delete route exists ---
app.get('/api/docs/:id/audit', auth, async (req,res)=>{
  const d = await pool.query(`SELECT * FROM documents WHERE id=$1`, [req.params.id]);
  if(!d.rows.length) return res.status(404).json({error:'Not found'});
  if(d.rows[0].owner_id !== req.user.id && req.user.role!=='admin') return res.status(403).json({error:'Only owner can see audit'});
  const r = await pool.query(`SELECT * FROM audit_log WHERE document_id=$1 ORDER BY created_at ASC`, [req.params.id]);
  res.json(r.rows);
});
app.get('/api/audit', auth, async (req,res)=>{
  const r = await pool.query(`SELECT * FROM audit_log WHERE actor_id=$1 OR document_id IN (SELECT id FROM documents WHERE owner_id=$1) ORDER BY created_at DESC LIMIT 100`, [req.user.id]);
  res.json(r.rows);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=> console.log('Running on '+PORT));cmd