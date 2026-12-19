require('dotenv').config();
const express = require('express'), cors = require('cors'), mongoose = require('mongoose');
const multer = require('multer'), jwt = require('jsonwebtoken'), crypto = require('crypto');
const { google } = require('googleapis'), { Readable } = require('stream');
const { MONGO_URI, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, BASE_URL, FRONTEND_URL, APP_PASSWORD, JWT_SECRET } = process.env;

mongoose.connect(MONGO_URI).then(() => console.log('Mongo connected'));
const { Schema, model } = mongoose;
const Drive = model('Drive', new Schema({ label: String, refreshToken: String, folderId: String }));
const Question = model('Question', new Schema({ exam: String, tab: String, text: String }, { timestamps: true }));
const Attempt = model('Attempt', new Schema({
  questionId: { type: Schema.Types.ObjectId, index: true }, fileName: String,
  driveId: Schema.Types.ObjectId, fileId: String, size: Number
}, { timestamps: true }));

// refresh tokens are stored encrypted (AES-256-GCM)
const KEY = Buffer.from(process.env.ENC_KEY, 'hex');
const enc = t => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const b = Buffer.concat([c.update(t, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), b].map(x => x.toString('hex')).join('.'); };
const dec = s => { const [iv, tag, b] = s.split('.').map(x => Buffer.from(x, 'hex'));
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(b), d.final()]).toString('utf8'); };

const oauth = () => new google.auth.OAuth2(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, BASE_URL + '/auth/google/callback');
async function driveClient(id) {
  const d = await Drive.findById(id); if (!d) throw new Error('Unknown drive');
  const o = oauth(); o.setCredentials({ refresh_token: dec(d.refreshToken) });
  return { d, api: google.drive({ version: 'v3', auth: o }) };
}
const quota = async api => {
  const { storageQuota: q } = (await api.about.get({ fields: 'storageQuota' })).data;
  const limit = Number(q.limit) || null, used = Number(q.usage) || 0;
  return { limit, used, free: limit ? limit - used : null };
};

const app = express();
app.use(cors({ origin: new URL(FRONTEND_URL).origin }));
app.use(express.json());
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 30 * 1024 * 1024 } });
const h = fn => (req, res) => fn(req, res).catch(e => res.status(500).json({ error: e.message }));

// ---- auth (single password -> JWT) ----
app.post('/api/login', (req, res) => {
  const a = Buffer.from(String(req.body.password || '')), b = Buffer.from(APP_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'AUTH' });
  res.json({ token: jwt.sign({ ok: 1 }, JWT_SECRET, { expiresIn: '7d' }) });
});
app.use('/api', (req, res, next) => {
  try { jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'AUTH' }); }
});

// ---- connect a Google Drive account ----
app.get('/api/auth-url', (req, res) => {
  const state = jwt.sign({ label: String(req.query.label || 'Drive') }, JWT_SECRET, { expiresIn: '10m' });
  const url = oauth().generateAuthUrl({ access_type: 'offline', prompt: 'consent', state,
    scope: ['https://www.googleapis.com/auth/drive.file'] });
  res.json({ url });
});
app.get('/auth/google/callback', async (req, res) => {
  try {
    const { label } = jwt.verify(req.query.state, JWT_SECRET);
    const o = oauth(); const { tokens } = await o.getToken(req.query.code);
    if (!tokens.refresh_token) return res.status(400).send('No refresh token. Remove this app at myaccount.google.com/permissions and try again.');
    o.setCredentials(tokens);
    const f = await google.drive({ version: 'v3', auth: o }).files.create({
      requestBody: { name: 'AnswerCopyVault', mimeType: 'application/vnd.google-apps.folder' }, fields: 'id' });
    await Drive.create({ label, refreshToken: enc(tokens.refresh_token), folderId: f.data.id });
    res.redirect(FRONTEND_URL);
  } catch (e) { res.status(400).send('Auth failed: ' + e.message); }
});

// ---- drives + quota ----
app.get('/api/drives', h(async (req, res) => {
  const list = await Drive.find();
  res.json(await Promise.all(list.map(async d => {
    try { return { _id: d._id, label: d.label, ...(await quota((await driveClient(d._id)).api)) }; }
    catch { return { _id: d._id, label: d.label + ' (error)', limit: null, used: 0, free: 0 }; }
  })));
}));

// ---- questions ----
app.get('/api/questions', h(async (req, res) => {
  const { exam, tab } = req.query;
  const qs = await Question.find({ exam, tab }).sort({ createdAt: 1 }).lean();
  const counts = await Attempt.aggregate([{ $match: { questionId: { $in: qs.map(q => q._id) } } },
    { $group: { _id: '$questionId', n: { $sum: 1 } } }]);
  const m = Object.fromEntries(counts.map(c => [String(c._id), c.n]));
  res.json(qs.map(q => ({ ...q, count: m[String(q._id)] || 0 })));
}));
app.post('/api/questions', h(async (req, res) => {
  const { exam, tab, text } = req.body;
  if (!exam || !tab || !text) return res.status(400).json({ error: 'Missing fields' });
  res.json(await Question.create({ exam, tab, text: text.trim() }));
}));

// ---- attempts ----
app.get('/api/attempts', h(async (req, res) =>
  res.json(await Attempt.find({ questionId: req.query.question }).sort({ createdAt: 1 }))));

app.post('/api/upload', upload.single('pdf'), h(async (req, res) => {
  const { driveId, questionId } = req.body, f = req.file;
  if (!f || f.mimetype !== 'application/pdf') return res.status(400).json({ error: 'PDF only' });
  const { d, api } = await driveClient(driveId);
  const q = await quota(api);
  if (q.free !== null && q.free < f.size) return res.status(507).json({ error: 'DRIVE_FULL' });
  const r = await api.files.create({
    requestBody: { name: f.originalname, parents: [d.folderId] },
    media: { mimeType: 'application/pdf', body: Readable.from(f.buffer) }, fields: 'id' });
  res.json(await Attempt.create({ questionId, fileName: f.originalname, driveId: d._id, fileId: r.data.id, size: f.size }));
}));

app.get('/api/pdf/:id', h(async (req, res) => {
  const a = await Attempt.findById(req.params.id);
  if (!a) return res.status(404).json({ error: 'Not found' });
  if (String(a.driveId) !== req.query.driveId)
    return res.status(409).json({ error: 'WRONG_DRIVE', correctDrive: a.driveId });
  const { api } = await driveClient(a.driveId);
  const r = await api.files.get({ fileId: a.fileId, alt: 'media' }, { responseType: 'stream' });
  res.setHeader('Content-Type', 'application/pdf');
  r.data.pipe(res);
}));

app.get('/', (_, res) => res.send('Vault API running'));
app.listen(process.env.PORT || 3000);
