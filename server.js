const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'wishtelle_jwt_secret_key_2026';

app.use(cors());
app.use(express.json());

// MySQL Database Connection Pool (Configured for Railway MySQL)
const dbConfig = process.env.DATABASE_URL
  ? { uri: process.env.DATABASE_URL }
  : {
      host: process.env.MYSQLHOST || process.env.DB_HOST || 'localhost',
      user: process.env.MYSQLUSER || process.env.DB_USER || 'root',
      password: process.env.MYSQLPASSWORD || process.env.DB_PASSWORD || '',
      database: process.env.MYSQLDATABASE || process.env.DB_NAME || 'wishtelle',
      port: process.env.MYSQLPORT || process.env.DB_PORT || 3306,
      waitForConnections: true,
      connectionLimit: 10,
      queueLimit: 0
    };

const pool = mysql.createPool(dbConfig);

// Auth Middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// Health Check Endpoint
app.get('/health', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT 1 + 1 AS solution');
    res.json({ status: 'ok', database: 'connected', solution: rows[0].solution });
  } catch (err) {
    res.status(500).json({ status: 'error', database: err.message });
  }
});

// ================= AUTHENTICATION ENDPOINTS =================

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();

    const {
      first_name, last_name, email, password, username, birthday, location, bio,
      interests, cheat_sheet
    } = req.body;

    if (!first_name || !last_name || !email || !password || !username) {
      return res.status(400).json({ error: 'Missing required account fields' });
    }

    const [existing] = await connection.query(
      'SELECT id FROM users WHERE email = ? OR username = ?',
      [email, username]
    );
    if (existing.length > 0) {
      return res.status(400).json({ error: 'Email or username already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const [userResult] = await connection.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, username, birthday, location, bio)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [first_name, last_name, email, hashedPassword, username, birthday || null, location || 'Calapan', bio || null]
    );

    const userId = userResult.insertId;

    if (interests && Array.isArray(interests)) {
      for (const interest of interests) {
        await connection.query(
          'INSERT INTO user_interests (user_id, interest_name) VALUES (?, ?)',
          [userId, interest]
        );
      }
    }

    const cs = cheat_sheet || {};
    await connection.query(
      `INSERT INTO user_cheat_sheet (user_id, shirt_size, shoe_size, shoe_size_unit, weight, height, favorite_colors, allergies)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        userId,
        cs.shirt_size || 'M',
        cs.shoe_size || '8',
        cs.shoe_size_unit || 'US',
        cs.weight || '',
        cs.height || '',
        cs.favorite_colors || '',
        cs.allergies || ''
      ]
    );

    const defaultCategories = ['Tech', 'Fashion', 'Home', 'Beauty', 'Gaming'];
    for (let i = 0; i < defaultCategories.length; i++) {
      await connection.query(
        'INSERT INTO categories (user_id, name, display_order) VALUES (?, ?, ?)',
        [userId, defaultCategories[i], i + 1]
      );
    }
    await connection.query(
      'INSERT INTO categories (user_id, name, display_order, is_default) VALUES (?, ?, ?, TRUE)',
      [userId, 'Uncategorized', defaultCategories.length + 1]
    );

    await connection.query(
      'INSERT INTO wishlist_boards (user_id, title, description) VALUES (?, ?, ?)',
      [userId, 'My Wishlist', 'My main wishlist board']
    );

    await connection.commit();

    const token = jwt.sign({ id: userId, username, email }, JWT_SECRET, { expiresIn: '30d' });

    res.status(201).json({
      message: 'User registered successfully',
      token,
      user: { id: userId, first_name, last_name, email, username }
    });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: 'Registration failed', details: err.message });
  } finally {
    connection.release();
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    const [users] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (users.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const user = users[0];
    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign({ id: user.id, username: user.username, email: user.email }, JWT_SECRET, { expiresIn: '30d' });

    res.json({
      token,
      user: {
        id: user.id,
        first_name: user.first_name,
        last_name: user.last_name,
        email: user.email,
        username: user.username,
        bio: user.bio,
        location: user.location,
        birthday: user.birthday
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const [users] = await pool.query('SELECT id, first_name, last_name, email, username, birthday, location, bio, avatar_url FROM users WHERE id = ?', [req.user.id]);
    if (users.length === 0) return res.status(404).json({ error: 'User not found' });
    res.json(users[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= USER PROFILE & CHEAT SHEET ENDPOINTS =================

// GET /api/users/:username
app.get('/api/users/:username', async (req, res) => {
  try {
    const { username } = req.params;
    const [users] = await pool.query(
      'SELECT id, first_name, last_name, username, birthday, location, bio, avatar_url FROM users WHERE username = ?',
      [username]
    );
    if (users.length === 0) return res.status(404).json({ error: 'User not found' });

    const user = users[0];
    const [interests] = await pool.query('SELECT interest_name FROM user_interests WHERE user_id = ?', [user.id]);
    const [cheatSheets] = await pool.query('SELECT * FROM user_cheat_sheet WHERE user_id = ?', [user.id]);
    const [boardCount] = await pool.query('SELECT COUNT(*) AS count FROM wishlist_boards WHERE user_id = ?', [user.id]);
    const [wishCount] = await pool.query(
      'SELECT COUNT(w.id) AS count, COALESCE(SUM(w.views_count), 0) AS total_views FROM wishes w JOIN wishlist_boards b ON w.board_id = b.id WHERE b.user_id = ?',
      [user.id]
    );

    res.json({
      ...user,
      interests: interests.map(i => i.interest_name),
      cheat_sheet: cheatSheets[0] || null,
      stats: {
        wishes: wishCount[0].count || 0,
        views: wishCount[0].total_views || 0,
        boards: boardCount[0].count || 0,
        gifts_received: 1
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= WISHLIST BOARDS ENDPOINTS =================

// GET /api/boards
app.get('/api/boards', authenticateToken, async (req, res) => {
  try {
    const [boards] = await pool.query(
      `SELECT b.*, COUNT(w.id) AS item_count
       FROM wishlist_boards b
       LEFT JOIN wishes w ON b.id = w.board_id
       WHERE b.user_id = ?
       GROUP BY b.id
       ORDER BY b.created_at DESC`,
      [req.user.id]
    );

    for (const board of boards) {
      const [images] = await pool.query(
        'SELECT image_url FROM wishes WHERE board_id = ? AND image_url IS NOT NULL LIMIT 3',
        [board.id]
      );
      board.preview_images = images.map(i => i.image_url);
    }

    res.json(boards);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/boards/:id
app.get('/api/boards/:id', async (req, res) => {
  try {
    const [boards] = await pool.query('SELECT * FROM wishlist_boards WHERE id = ?', [req.params.id]);
    if (boards.length === 0) return res.status(404).json({ error: 'Board not found' });
    const board = boards[0];

    await pool.query('UPDATE wishlist_boards SET views_count = views_count + 1 WHERE id = ?', [board.id]);

    const [wishes] = await pool.query(
      `SELECT w.*, c.name AS category_name
       FROM wishes w
       LEFT JOIN categories c ON w.category_id = c.id
       WHERE w.board_id = ?
       ORDER BY w.created_at DESC`,
      [board.id]
    );

    for (const wish of wishes) {
      const [details] = await pool.query('SELECT detail_name, detail_value FROM wish_details WHERE wish_id = ?', [wish.id]);
      wish.details = details;

      const [activity] = await pool.query(
        'SELECT action_type, COUNT(*) AS count FROM wish_activity WHERE wish_id = ? GROUP BY action_type',
        [wish.id]
      );
      wish.activity_stats = activity.reduce((acc, curr) => {
        acc[curr.action_type] = curr.count;
        return acc;
      }, { viewed: 0, planning: 0, bought: 0 });
    }

    board.wishes = wishes;
    res.json(board);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/boards
app.post('/api/boards', authenticateToken, async (req, res) => {
  try {
    const { title, description } = req.body;
    if (!title) return res.status(400).json({ error: 'Board title is required' });
    const [result] = await pool.query(
      'INSERT INTO wishlist_boards (user_id, title, description) VALUES (?, ?, ?)',
      [req.user.id, title, description || null]
    );
    res.status(201).json({ id: result.insertId, title, description });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= CATEGORIES ENDPOINTS =================

// GET /api/categories
app.get('/api/categories', authenticateToken, async (req, res) => {
  try {
    const [categories] = await pool.query(
      `SELECT c.*, COUNT(w.id) AS wish_count
       FROM categories c
       LEFT JOIN wishes w ON c.id = w.category_id
       WHERE c.user_id = ?
       GROUP BY c.id
       ORDER BY c.display_order ASC`,
      [req.user.id]
    );
    res.json(categories);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/categories
app.post('/api/categories', authenticateToken, async (req, res) => {
  try {
    const { name, color_hex } = req.body;
    if (!name) return res.status(400).json({ error: 'Category name required' });
    const [result] = await pool.query(
      'INSERT INTO categories (user_id, name, color_hex) VALUES (?, ?, ?)',
      [req.user.id, name, color_hex || '#5B50D6']
    );
    res.status(201).json({ id: result.insertId, name, color_hex: color_hex || '#5B50D6' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= WISHES / GIFTS ENDPOINTS =================

// POST /api/wishes
app.post('/api/wishes', authenticateToken, async (req, res) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();

    const {
      board_id, category_id, title, product_url, image_url, price, expected_date, priority, quantity, description, details
    } = req.body;

    if (!board_id || !title) {
      return res.status(400).json({ error: 'Board ID and wish title are required' });
    }

    const [wishResult] = await connection.query(
      `INSERT INTO wishes (board_id, category_id, title, product_url, image_url, price, expected_date, priority, quantity, description)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        board_id,
        category_id || null,
        title,
        product_url || null,
        image_url || 'https://images.unsplash.com/photo-1549298916-b41d501d3772',
        price || 0.00,
        expected_date || null,
        priority || 'Want it',
        quantity || 1,
        description || null
      ]
    );

    const wishId = wishResult.insertId;

    if (details && Array.isArray(details)) {
      for (const d of details) {
        await connection.query(
          'INSERT INTO wish_details (wish_id, detail_name, detail_value) VALUES (?, ?, ?)',
          [wishId, d.name, d.value]
        );
      }
    }

    await connection.commit();
    res.status(201).json({ id: wishId, message: 'Wish added successfully' });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    connection.release();
  }
});

// GET /api/wishes/:id
app.get('/api/wishes/:id', async (req, res) => {
  try {
    const [wishes] = await pool.query(
      `SELECT w.*, c.name AS category_name, b.title AS board_title
       FROM wishes w
       LEFT JOIN categories c ON w.category_id = c.id
       LEFT JOIN wishlist_boards b ON w.board_id = b.id
       WHERE w.id = ?`,
      [req.params.id]
    );

    if (wishes.length === 0) return res.status(404).json({ error: 'Wish not found' });
    const wish = wishes[0];

    await pool.query('UPDATE wishes SET views_count = views_count + 1 WHERE id = ?', [wish.id]);

    const [details] = await pool.query('SELECT detail_name, detail_value FROM wish_details WHERE wish_id = ?', [wish.id]);
    wish.details = details;

    const [activity] = await pool.query('SELECT * FROM wish_activity WHERE wish_id = ? ORDER BY created_at DESC', [wish.id]);
    wish.activity = activity;

    res.json(wish);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/wishes/:id/plan (Guest planning to buy)
app.post('/api/wishes/:id/plan', async (req, res) => {
  try {
    const { guest_identifier, planned_date, planned_time, remind_me } = req.body;
    await pool.query(
      `INSERT INTO wish_activity (wish_id, guest_identifier, action_type, planned_date, planned_time, remind_me)
       VALUES (?, ?, 'planning', ?, ?, ?)`,
      [req.params.id, guest_identifier || 'guest_anon', planned_date || null, planned_time || null, remind_me || false]
    );
    res.json({ message: 'Marked as planning to buy' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/wishes/:id/buy (Guest marking as bought)
app.post('/api/wishes/:id/buy', async (req, res) => {
  try {
    const { guest_identifier, bought_date, bought_time, remind_me } = req.body;
    await pool.query(
      `INSERT INTO wish_activity (wish_id, guest_identifier, action_type, bought_date, bought_time, remind_me)
       VALUES (?, ?, 'bought', ?, ?, ?)`,
      [req.params.id, guest_identifier || 'guest_anon', bought_date || null, bought_time || null, remind_me || false]
    );
    res.json({ message: 'Marked as bought' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/wishes/:id
app.delete('/api/wishes/:id', authenticateToken, async (req, res) => {
  try {
    await pool.query('DELETE FROM wishes WHERE id = ?', [req.params.id]);
    res.json({ message: 'Wish deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Start Server
app.listen(PORT, () => {
  console.log(`WishTelle Backend API Server running on port ${PORT}`);
});