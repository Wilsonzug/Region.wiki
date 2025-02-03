Welcome to the Region wiki! const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

// Database connection
const pool = new Pool({
  user: 'your_db_user',
  host: 'localhost',
  database: 'bank_app',
  password: 'your_db_password',
  port: 5432,
});

// JWT secret key
const JWT_SECRET = 'your_jwt_secret_key';

// Register a new user
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);

  try {
    const result = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id',
      [username, hashedPassword]
    );
    res.status(201).json({ userId: result.rows[0].id });
  } catch (error) {
    res.status(500).json({ error: 'User registration failed' });
  }
});

// Login and generate JWT token
app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    const user = result.rows[0];

    if (user && await bcrypt.compare(password, user.password_hash)) {
      const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '1h' });
      res.json({ token });
    } else {
      res.status(401).json({ error: 'Invalid credentials' });
    }
  } catch (error) {
    res.status(500).json({ error: 'Login failed' });
  }
});

// Get account balance (protected route)
app.get('/balance', async (req, res) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const result = await pool.query('SELECT balance FROM accounts WHERE user_id = $1', [decoded.userId]);
    res.json({ balance: result.rows[0].balance });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch balance' });
  }
});

// Transfer money (protected route)
app.post('/transfer', async (req, res) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  const { receiverId, amount } = req.body;

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const senderId = decoded.userId;

    // Deduct from sender
    await pool.query('UPDATE accounts SET balance = balance - $1 WHERE user_id = $2', [amount, senderId]);

    // Add to receiver
    await pool.query('UPDATE accounts SET balance = balance + $1 WHERE user_id = $2', [amount, receiverId]);

    // Record transaction
    await pool.query(
      'INSERT INTO transactions (sender_account_id, receiver_account_id, amount) VALUES ($1, $2, $3)',
      [senderId, receiverId, amount]
    );

    res.json({ message: 'Transfer successful' });
  } catch (error) {
    res.status(500).json({ error: 'Transfer failed' });
  }
});

// Start the server
app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});