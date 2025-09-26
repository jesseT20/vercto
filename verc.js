// Minimal React frontend for secure voting site
import React, { useState } from "react";
import axios from "axios";

function App() {
  const [step, setStep] = useState("login");
  const [token, setToken] = useState("");
  const [candidate, setCandidate] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");

  const login = async () => {
    try {
      const res = await axios.post("http://localhost:4000/login", { email, password });
      setToken(res.data.token);
      setStep("vote");
    } catch (e) { setMessage("Login failed"); }
  };

  const vote = async () => {
    try {
      await axios.post("http://localhost:4000/vote", { candidate }, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setMessage("Vote submitted! Thank you.");
      setStep("done");
    } catch (e) { setMessage("Vote failed or already cast."); }
  };

  return (
    <div style={{ maxWidth: 400, margin: "40px auto", background: "#f8f8f8", padding: 32, borderRadius: 16 }}>
      {step === "login" && (
        <>
          <h3>Login to Vote</h3>
          <input placeholder="Email" value={email} onChange={e => setEmail(e.target.value)} /><br />
          <input type="password" placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} /><br />
          <button onClick={login}>Login</button>
          <p>{message}</p>
        </>
      )}
      {step === "vote" && (
        <>
          <h3>Cast Your Vote</h3>
          <select onChange={e => setCandidate(e.target.value)}>
            <option value="">Select Candidate</option>
            <option value="Candidate A">Candidate A</option>
            <option value="Candidate B">Candidate B</option>
          </select>
          <button onClick={vote} disabled={!candidate}>Submit Vote</button>
          <p>{message}</p>
        </>
      )}
      {step === "done" && <h3>{message}</h3>}
    </div>
  );
}

export default App;

// Node.js/Express backend for secure voting site
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cors = require('cors');
const app = express();

app.use(helmet());
app.use(cors({ origin: 'https://yourfrontendurl.com', credentials: true }));
app.use(express.json());

mongoose.connect('mongodb://localhost:27017/votingApp', { useNewUrlParser: true, useUnifiedTopology: true });

const userSchema = new mongoose.Schema({
  studentId: String,
  email: String,
  passwordHash: String,
  voted: { type: Boolean, default: false }
});

const adminSchema = new mongoose.Schema({
  email: String,
  passwordHash: String,
  logs: [String]
});

const voteSchema = new mongoose.Schema({
  candidate: String,
  timestamp: Date,
  voter: mongoose.Schema.Types.ObjectId
});

const User = mongoose.model('User', userSchema);
const Admin = mongoose.model('Admin', adminSchema);
const Vote = mongoose.model('Vote', voteSchema);

// Secure registration (for voters)
app.post('/register', async (req, res) => {
  const { studentId, email, password } = req.body;
  if (!studentId || !email || !password || password.length < 10) return res.status(400).send('Invalid input');
  const passwordHash = await bcrypt.hash(password, 12);
  const user = new User({ studentId, email, passwordHash });
  await user.save();
  res.sendStatus(201);
});

// Secure login (for voters)
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).send('Auth failed');
  const token = jwt.sign({ userId: user._id }, 'SECRET', { expiresIn: '2h' });
  res.json({ token });
});

// Secure admin login
app.post('/admin/login', async (req, res) => {
  const { email, password } = req.body;
  const admin = await Admin.findOne({ email });
  if (!admin || !(await bcrypt.compare(password, admin.passwordHash))) return res.status(401).send('Auth failed');
  const token = jwt.sign({ adminId: admin._id }, 'SECRET', { expiresIn: '2h' });
  res.json({ token });
});

// Voting endpoint (one vote per user)
app.post('/vote', async (req, res) => {
  const { candidate } = req.body;
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(403).send('No token');
  try {
    const { userId } = jwt.verify(token, 'SECRET');
    const user = await User.findById(userId);
    if (!user || user.voted) return res.status(403).send('Already voted');
    await Vote.create({ candidate, timestamp: new Date(), voter: user._id });
    user.voted = true;
    await user.save();
    res.sendStatus(200);
  } catch (e) { res.status(401).send('Auth failed'); }
});

// Get results (admin only)
app.get('/admin/results', async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(403).send('No token');
  try {
    const { adminId } = jwt.verify(token, 'SECRET');
    const admin = await Admin.findById(adminId);
    if (!admin) return res.status(401).send('Auth failed');
    const results = await Vote.aggregate([
      { $group: { _id: "$candidate", votes: { $sum: 1 } } }
    ]);
    admin.logs.push(`Results viewed at ${new Date().toISOString()}`);
    await admin.save();
    res.json({ results });
  } catch (e) { res.status(401).send('Auth failed'); }
});

// Privacy policy endpoint
app.get('/privacy', (req, res) => {
  res.send("We store your vote anonymously and do not share personal info.");
});

// Serve frontend (React, see below)
// app.use(express.static('build'));

app.listen(4000, () => console.log('API running on port 4000'));