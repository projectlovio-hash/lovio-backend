require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const JWT_SECRET = process.env.JWT_SECRET || 'lovio_dev_secret';
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/lovio_db';

mongoose
  .connect(MONGODB_URI)
  .then(() => console.log('Connected to MongoDB'))
  .catch((err) => console.error('MongoDB connection error:', err));

function nowIstString() {
  return new Date().toLocaleString('en-IN', {
    timeZone: 'Asia/Kolkata',
    hour12: true,
  }) + ' IST';
}

const userSchema = new mongoose.Schema(
  {
    fullName: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    gender: { type: String, default: 'Other' },
    passwordHash: { type: String, required: true },
    createdAtIST: { type: String, default: nowIstString },
  },
  { timestamps: true }
);

const backupSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, unique: true },
    personas: { type: Array, default: [] },
    messages: { type: Array, default: [] },
    memories: { type: Array, default: [] },
    letters: { type: Array, default: [] },
    moods: { type: Array, default: [] },
    updatedAtIST: { type: String, default: nowIstString },
  },
  { timestamps: true }
);

const User = mongoose.model('User', userSchema);
const UserBackup = mongoose.model('UserBackup', backupSchema);

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.get('/health', (_req, res) => {
  const ready = mongoose.connection.readyState === 1;
  res.status(ready ? 200 : 500).json({ ok: ready, db: 'mongodb' });
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { fullName, email, password, gender } = req.body || {};
    if (!fullName || !email || !password || password.length < 6) {
      return res.status(400).json({ error: 'Name, email, and 6+ char password required.' });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const cleanGender = String(gender || 'Other').trim();
    const existing = await User.findOne({ email: cleanEmail });
    if (existing) {
      return res.status(409).json({ error: 'Email already registered.' });
    }
    const passwordHash = await bcrypt.hash(String(password), 10);
    const created = await User.create({
      fullName: String(fullName).trim(),
      email: cleanEmail,
      gender: cleanGender,
      passwordHash,
    });
    const user = {
      id: created._id.toString(),
      fullName: created.fullName,
      email: created.email,
      gender: created.gender,
    };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required.' });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const found = await User.findOne({ email: cleanEmail });
    if (!found) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const valid = await bcrypt.compare(String(password), found.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const user = {
      id: found._id.toString(),
      fullName: found.fullName,
      email: found.email,
      gender: found.gender || 'Other',
    };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/sync/push', authMiddleware, async (req, res) => {
  try {
    const { personas, messages, memories, letters, moods } = req.body || {};
    await UserBackup.findOneAndUpdate(
      { userId: req.user.id },
      {
        userId: req.user.id,
        personas: personas || [],
        messages: messages || [],
        memories: memories || [],
        letters: letters || [],
        moods: moods || [],
        updatedAtIST: nowIstString(),
      },
      { upsert: true, new: true }
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/sync/pull', authMiddleware, async (req, res) => {
  try {
    const backup = await UserBackup.findOne({ userId: req.user.id });
    if (!backup) {
      return res.json({ empty: true });
    }
    res.json({
      empty: false,
      personas: backup.personas,
      messages: backup.messages,
      memories: backup.memories,
      letters: backup.letters,
      moods: backup.moods,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const port = Number(process.env.PORT || 4000);
app.listen(port, () => {
  console.log(`Lovio MongoDB API listening on port ${port}`);
});
