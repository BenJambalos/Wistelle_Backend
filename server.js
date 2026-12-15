const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'wishtelle_jwt_secret_key_2026';
const normalizeEmail = (value) => String(value || '').trim().toLowerCase();

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// MySQL Database Connection Pool (Configured for Railway MySQL)
const dbConfig = process.env.DATABASE_URL
  ? (() => {
      const url = new URL(process.env.DATABASE_URL);
      return {
        host: url.hostname,
        port: Number(url.port || 3306),
        user: decodeURIComponent(url.username),
        password: decodeURIComponent(url.password),
        database: url.pathname.replace(/^\//, ''),
        waitForConnections: true,
        connectionLimit: 10,
        queueLimit: 0
      };
    })()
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

const normalizeDate = (value) => {
  if (!value) return null;
  const iso = String(value).match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) return `${iso[1]}-${iso[2]}-${iso[3]}`;
  const us = String(value).match(/^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/);
  if (us) return `${us[3]}-${us[1].padStart(2, '0')}-${us[2].padStart(2, '0')}`;
  return null;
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

// POST /api/auth/register (Multi-step setup backend)
app.post('/api/auth/register', async (req, res) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();

    const {
      first_name, last_name, password, username, birthday, location, bio,
      interests, cheat_sheet
    } = req.body;
    const email = normalizeEmail(req.body.email);

    if (!first_name || !last_name || !email || !password || !username) {
      return res.status(400).json({ error: 'Missing required account fields' });
    }

    // Check existing email / username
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
      [first_name, last_name, email, hashedPassword, username, normalizeDate(birthday), location || 'Calapan', bio || null]
    );

    const userId = userResult.insertId;

    // Save Interests (Step 2)
    if (interests && Array.isArray(interests)) {
      for (const interest of interests) {
        await connection.query(
          'INSERT INTO user_interests (user_id, interest_name) VALUES (?, ?)',
          [userId, interest]
        );
      }
    }

    // Save Gifting Cheat Sheet (Step 3)
    const cs = cheat_sheet || {};
    const [csResult] = await connection.query(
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
    if (Array.isArray(cs.custom_fields)) {
      for (const field of cs.custom_fields) {
        if (!field?.name || !field?.value) continue;
        await connection.query(
          'INSERT INTO cheat_sheet_custom_fields (cheat_sheet_id, field_name, field_value) VALUES (?, ?, ?)',
          [csResult.insertId, String(field.name).trim(), String(field.value).trim()]
        );
      }
    }

    // Default categories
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

    // Default Board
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
    console.error('Registration error:', err);
    res.status(500).json({ error: 'Registration failed', details: err.message });
  } finally {
    connection.release();
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email);
    const { password } = req.body;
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
    const user = users[0];
    const [interests] = await pool.query('SELECT interest_name FROM user_interests WHERE user_id = ?', [req.user.id]);
    const [cheatSheets] = await pool.query('SELECT * FROM user_cheat_sheet WHERE user_id = ?', [req.user.id]);
    const [boardCount] = await pool.query('SELECT COUNT(*) AS count FROM wishlist_boards WHERE user_id = ?', [req.user.id]);
    const [wishCount] = await pool.query(
      'SELECT COUNT(w.id) AS count, COALESCE(SUM(w.views_count), 0) AS total_views FROM wishes w JOIN wishlist_boards b ON w.board_id = b.id WHERE b.user_id = ?',
      [req.user.id]
    );
    const [receivedCount] = await pool.query(
      `SELECT COUNT(*) AS count FROM wish_activity wa
       JOIN wishes w ON w.id = wa.wish_id
       JOIN wishlist_boards b ON b.id = w.board_id
       WHERE b.user_id = ? AND wa.action_type = 'bought'`,
      [req.user.id]
    );
    let cheatSheet = cheatSheets[0] || null;
    if (cheatSheet) {
      const [customFields] = await pool.query(
        'SELECT id, field_name, field_value FROM cheat_sheet_custom_fields WHERE cheat_sheet_id = ?',
        [cheatSheet.id]
      );
      cheatSheet.custom_fields = customFields;
    }
    res.json({
      ...user,
      interests: interests.map(i => i.interest_name),
      cheat_sheet: cheatSheet,
      stats: {
        wishes: wishCount[0].count || 0,
        views: wishCount[0].total_views || 0,
        boards: boardCount[0].count || 0,
        gifts_received: receivedCount[0].count || 0
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= USER PROFILE & CHEAT SHEET ENDPOINTS =================

// GET /api/users/:username (Public or Auth profile view)
app.get('/api/users/:username', async (req, res) => {
  try {
    const { username } = req.params;
    const [users] = await pool.query(
      'SELECT id, first_name, last_name, username, birthday, location, bio, avatar_url FROM users WHERE username = ?',
      [username]
    );
    if (users.length === 0) return res.status(404).json({ error: 'User not found' });

    const user = users[0];

    // Get Interests
    const [interests] = await pool.query('SELECT interest_name FROM user_interests WHERE user_id = ?', [user.id]);

    // Get Cheat Sheet
    const [cheatSheets] = await pool.query('SELECT * FROM user_cheat_sheet WHERE user_id = ?', [user.id]);

    // Get Stats
    const [boardCount] = await pool.query('SELECT COUNT(*) AS count FROM wishlist_boards WHERE user_id = ?', [user.id]);
    const [wishCount] = await pool.query(
      'SELECT COUNT(w.id) AS count, COALESCE(SUM(w.views_count), 0) AS total_views FROM wishes w JOIN wishlist_boards b ON w.board_id = b.id WHERE b.user_id = ?',
      [user.id]
    );
    const [receivedCount] = await pool.query(
      `SELECT COUNT(*) AS count FROM wish_activity wa
       JOIN wishes w ON w.id = wa.wish_id
       JOIN wishlist_boards b ON b.id = w.board_id
       WHERE b.user_id = ? AND wa.action_type = 'bought'`,
      [user.id]
    );

    let cheatSheet = cheatSheets[0] || null;
    if (cheatSheet) {
      const [customFields] = await pool.query(
        'SELECT id, field_name, field_value FROM cheat_sheet_custom_fields WHERE cheat_sheet_id = ?',
        [cheatSheet.id]
      );
      cheatSheet.custom_fields = customFields;
    }

    res.json({
      ...user,
      interests: interests.map(i => i.interest_name),
      cheat_sheet: cheatSheet,
      stats: {
        wishes: wishCount[0].count || 0,
        views: wishCount[0].total_views || 0,
        boards: boardCount[0].count || 0,
        gifts_received: receivedCount[0].count || 0
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/users/:username/boards (Public boards of specified user for Guest view)
app.get('/api/users/:username/boards', async (req, res) => {
  try {
    const { username } = req.params;
    const [users] = await pool.query('SELECT id FROM users WHERE username = ?', [username]);
    if (users.length === 0) return res.status(404).json({ error: 'User not found' });
    const userId = users[0].id;
    const [boards] = await pool.query(
      `SELECT b.*, COUNT(w.id) AS item_count
       FROM wishlist_boards b
       LEFT JOIN wishes w ON b.id = w.board_id
       WHERE b.user_id = ? AND b.visibility <> 'hidden'
       GROUP BY b.id
       ORDER BY b.created_at DESC`,
      [userId]
    );

    for (const board of boards) {
      const [images] = await pool.query(
        'SELECT image_url, product_url FROM wishes WHERE board_id = ? LIMIT 3',
        [board.id]
      );
      board.preview_items = images.map(i => ({
        image_url: i.image_url || null,
        product_url: i.product_url || null
      }));
      board.preview_images = board.preview_items
        .map(i => i.image_url)
        .filter(Boolean);
    }
    res.json(boards);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /api/users/profile
app.put('/api/users/profile', authenticateToken, async (req, res) => {
  try {
    const { first_name, last_name, username, birthday, location, bio, avatar_url } = req.body;
    if (!first_name || !last_name || !username) {
      return res.status(400).json({ error: 'First name, last name, and username are required' });
    }
    const [existing] = await pool.query(
      'SELECT id FROM users WHERE username = ? AND id <> ?',
      [username, req.user.id]
    );
    if (existing.length > 0) return res.status(409).json({ error: 'Username already exists' });

    await pool.query(
      `UPDATE users SET first_name = ?, last_name = ?, username = ?, birthday = ?, location = ?, bio = ?,
        avatar_url = COALESCE(NULLIF(?, ''), avatar_url)
       WHERE id = ?`,
      [first_name, last_name, username, normalizeDate(birthday), location || null, bio || null, avatar_url || null, req.user.id]
    );
    res.json({ message: 'Profile updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /api/users/me/interests
app.put('/api/users/me/interests', authenticateToken, async (req, res) => {
  const connection = await pool.getConnection();
  try {
    const interests = Array.isArray(req.body.interests)
      ? req.body.interests.map(value => String(value).trim()).filter(Boolean)
      : [];

    await connection.beginTransaction();
    await connection.query('DELETE FROM user_interests WHERE user_id = ?', [req.user.id]);
    for (const interest of [...new Set(interests)]) {
      await connection.query(
        'INSERT INTO user_interests (user_id, interest_name) VALUES (?, ?)',
        [req.user.id, interest]
      );
    }
    await connection.commit();
    res.json({ message: 'Interests updated', interests });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    connection.release();
  }
});

// GET /api/users/me/cheatsheet
app.get('/api/users/me/cheatsheet', authenticateToken, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM user_cheat_sheet WHERE user_id = ?', [req.user.id]);
    if (rows.length === 0) return res.json(null);
    const cheatSheet = rows[0];
    const [customFields] = await pool.query('SELECT id, field_name, field_value FROM cheat_sheet_custom_fields WHERE cheat_sheet_id = ?', [cheatSheet.id]);
    cheatSheet.custom_fields = customFields;
    res.json(cheatSheet);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /api/users/me/cheatsheet
app.put('/api/users/me/cheatsheet', authenticateToken, async (req, res) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const { shirt_size, shoe_size, shoe_size_unit, weight, height, favorite_colors, allergies, custom_fields } = req.body;
    await connection.query(
      `INSERT INTO user_cheat_sheet (user_id, shirt_size, shoe_size, shoe_size_unit, weight, height, favorite_colors, allergies)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE shirt_size = VALUES(shirt_size), shoe_size = VALUES(shoe_size),
       shoe_size_unit = VALUES(shoe_size_unit), weight = VALUES(weight), height = VALUES(height),
       favorite_colors = VALUES(favorite_colors), allergies = VALUES(allergies)`,
      [req.user.id, shirt_size, shoe_size, shoe_size_unit, weight, height, favorite_colors, allergies]
    );
    const [cheatSheetRows] = await connection.query(
      'SELECT id FROM user_cheat_sheet WHERE user_id = ?',
      [req.user.id]
    );
    const cheatSheetId = cheatSheetRows[0].id;
    await connection.query('DELETE FROM cheat_sheet_custom_fields WHERE cheat_sheet_id = ?', [cheatSheetId]);
    if (Array.isArray(custom_fields)) {
      for (const field of custom_fields) {
        if (!field || !String(field.name || '').trim() || !String(field.value || '').trim()) continue;
        await connection.query(
          'INSERT INTO cheat_sheet_custom_fields (cheat_sheet_id, field_name, field_value) VALUES (?, ?, ?)',
          [cheatSheetId, String(field.name).trim(), String(field.value).trim()]
        );
      }
    }
    await connection.commit();
    res.json({ message: 'Cheat sheet updated' });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    connection.release();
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

    // Attach sample previews
    for (const board of boards) {
      const [images] = await pool.query(
        'SELECT image_url, product_url FROM wishes WHERE board_id = ? LIMIT 3',
        [board.id]
      );
      board.preview_items = images.map(i => ({
        image_url: i.image_url || null,
        product_url: i.product_url || null
      }));
      board.preview_images = board.preview_items
        .map(i => i.image_url)
        .filter(Boolean);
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

    // Increment views
    await pool.query('UPDATE wishlist_boards SET views_count = views_count + 1 WHERE id = ?', [board.id]);

    // Get Wishes
    const [wishes] = await pool.query(
      `SELECT w.*, c.name AS category_name
       FROM wishes w
       LEFT JOIN categories c ON w.category_id = c.id
       WHERE w.board_id = ?
       ORDER BY w.created_at DESC`,
      [board.id]
    );

    // Attach details & activity status for each wish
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
    const { title, description, cover_image_url, occasion_date, visibility } = req.body;
    if (!title) return res.status(400).json({ error: 'Board title is required' });
    const [result] = await pool.query(
      `INSERT INTO wishlist_boards
       (user_id, title, description, cover_image_url, occasion_date, visibility)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        req.user.id,
        title,
        description || null,
        cover_image_url || null,
        normalizeDate(occasion_date),
        visibility === 'hidden' ? 'hidden' : 'link'
      ]
    );
    res.status(201).json({ id: result.insertId, title, description });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /api/boards/:id
app.put('/api/boards/:id', authenticateToken, async (req, res) => {
  try {
    const { title, description, cover_image_url, occasion_date, visibility } = req.body;
    if (!title) return res.status(400).json({ error: 'Board title is required' });
    const [result] = await pool.query(
      `UPDATE wishlist_boards
       SET title = ?, description = ?, cover_image_url = COALESCE(?, cover_image_url),
           occasion_date = ?, visibility = ?
       WHERE id = ? AND user_id = ?`,
      [
        title,
        description || null,
        cover_image_url || null,
        normalizeDate(occasion_date),
        visibility === 'hidden' ? 'hidden' : 'link',
        req.params.id,
        req.user.id
      ]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: 'Board not found' });
    res.json({ message: 'Board updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/boards/:id
app.delete('/api/boards/:id', authenticateToken, async (req, res) => {
  try {
    const [result] = await pool.query(
      'DELETE FROM wishlist_boards WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: 'Board not found' });
    res.json({ message: 'Board deleted successfully' });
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
    res.json(categories.map(category => ({
      ...category,
      is_default: Boolean(category.is_default)
    })));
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

// PUT /api/categories/:id
app.put('/api/categories/:id', authenticateToken, async (req, res) => {
  try {
    const categoryId = Number(req.params.id);
    if (!Number.isInteger(categoryId) || categoryId < 1) {
      return res.status(400).json({ error: 'Invalid category ID' });
    }

    const body = req.body || {};
    const updates = [];
    const values = [];
    if (body.name !== undefined) {
      if (typeof body.name !== 'string' || !body.name.trim()) {
        return res.status(400).json({ error: 'Category name required' });
      }
      updates.push('name = ?');
      values.push(body.name.trim());
    }
    if (body.color_hex !== undefined) {
      if (typeof body.color_hex !== 'string' || !body.color_hex.trim()) {
        return res.status(400).json({ error: 'Category color required' });
      }
      updates.push('color_hex = ?');
      values.push(body.color_hex.trim());
    }
    if (updates.length === 0) {
      return res.status(400).json({ error: 'No category changes provided' });
    }

    values.push(categoryId, req.user.id);
    const [result] = await pool.query(
      `UPDATE categories SET ${updates.join(', ')} WHERE id = ? AND user_id = ?`,
      values
    );
    if (result.affectedRows === 0) {
      const [categories] = await pool.query(
        'SELECT id FROM categories WHERE id = ? AND user_id = ?',
        [categoryId, req.user.id]
      );
      if (categories.length === 0) {
        return res.status(404).json({ error: 'Category not found for this user' });
      }
    }
    res.json({ message: 'Category updated' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/categories/:id
app.delete('/api/categories/:id', authenticateToken, async (req, res) => {
  let connection;
  try {
    const categoryId = Number(req.params.id);
    if (!Number.isInteger(categoryId) || categoryId < 1) {
      return res.status(400).json({ error: 'Invalid category ID' });
    }

    const reallocateCategoryId = req.body?.reallocate_category_id;
    const hasReallocationTarget =
      reallocateCategoryId !== undefined &&
      reallocateCategoryId !== null &&
      reallocateCategoryId !== '';
    connection = await pool.getConnection();
    await connection.beginTransaction();
    const [categories] = await connection.query(
      'SELECT id FROM categories WHERE id = ? AND user_id = ? FOR UPDATE',
      [categoryId, req.user.id]
    );
    if (categories.length === 0) {
      await connection.rollback();
      return res.status(404).json({ error: 'Category not found for this user' });
    }

    let targetCategoryId = null;
    if (hasReallocationTarget) {
      targetCategoryId = Number(reallocateCategoryId);
      if (!Number.isInteger(targetCategoryId) || targetCategoryId === categoryId) {
        await connection.rollback();
        return res.status(400).json({ error: 'Choose a different valid category for the wishes' });
      }
      const [targets] = await connection.query(
        'SELECT id FROM categories WHERE id = ? AND user_id = ? FOR UPDATE',
        [targetCategoryId, req.user.id]
      );
      if (targets.length === 0) {
        await connection.rollback();
        return res.status(403).json({ error: 'You can only move wishes to one of your own categories' });
      }
    } else {
      const [defaultCategories] = await connection.query(
        'SELECT id FROM categories WHERE user_id = ? AND is_default = TRUE AND id <> ? LIMIT 1',
        [req.user.id, categoryId]
      );
      if (defaultCategories.length > 0) targetCategoryId = defaultCategories[0].id;
    }

    if (targetCategoryId !== null) {
      await connection.query(
        `UPDATE wishes w
         JOIN wishlist_boards b ON b.id = w.board_id
         SET w.category_id = ?
         WHERE w.category_id = ? AND b.user_id = ?`,
        [targetCategoryId, categoryId, req.user.id]
      );
    }

    const [deleteResult] = await connection.query(
      'DELETE FROM categories WHERE id = ? AND user_id = ?',
      [categoryId, req.user.id]
    );
    if (deleteResult.affectedRows !== 1) {
      await connection.rollback();
      return res.status(404).json({ error: 'Category not found for this user' });
    }

    await connection.commit();
    res.json({ message: 'Category deleted successfully' });
  } catch (err) {
    if (connection) await connection.rollback();
    console.error('Category deletion failed:', err);
    res.status(500).json({ error: err.message });
  } finally {
    connection?.release();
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
    const [boardRows] = await connection.query(
      'SELECT id FROM wishlist_boards WHERE id = ? AND user_id = ?',
      [board_id, req.user.id]
    );
    if (boardRows.length === 0) {
      await connection.rollback();
      return res.status(403).json({ error: 'Board does not belong to the authenticated user' });
    }
    if (category_id) {
      const [categoryRows] = await connection.query(
        'SELECT id FROM categories WHERE id = ? AND user_id = ?',
        [category_id, req.user.id]
      );
      if (categoryRows.length === 0) {
        await connection.rollback();
        return res.status(400).json({ error: 'Category does not belong to the authenticated user' });
      }
    }

    const [wishResult] = await connection.query(
      `INSERT INTO wishes (board_id, category_id, title, product_url, image_url, price, expected_date, priority, quantity, description)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        board_id,
        category_id || null,
        title,
        product_url || null,
        image_url || null,
        price || 0.00,
        normalizeDate(expected_date),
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

    // Increment view count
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

// PUT /api/wishes/:id
app.put('/api/wishes/:id', authenticateToken, async (req, res) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const {
      category_id, title, product_url, image_url, price, currency,
      expected_date, priority, quantity, is_received, description, details
    } = req.body;
    if (!title) {
      await connection.rollback();
      return res.status(400).json({ error: 'Wish title is required' });
    }
    const [result] = await connection.query(
      `UPDATE wishes w
       JOIN wishlist_boards b ON b.id = w.board_id
       SET w.category_id = ?, w.title = ?, w.product_url = ?, w.image_url = ?, w.price = ?,
           w.currency = COALESCE(?, w.currency), w.expected_date = ?, w.priority = ?,
           w.quantity = ?, w.is_received = ?, w.description = ?
       WHERE w.id = ? AND b.user_id = ?`,
      [
        category_id || null, title, product_url || null, image_url || null,
        price || 0, currency || null, expected_date || null, priority || 'Want it',
        quantity || 1, is_received ? 1 : 0, description || null,
        req.params.id, req.user.id
      ]
    );
    if (result.affectedRows === 0) {
      await connection.rollback();
      return res.status(404).json({ error: 'Wish not found' });
    }
    if (Array.isArray(details)) {
      await connection.query('DELETE FROM wish_details WHERE wish_id = ?', [req.params.id]);
      for (const detail of details) {
        if (!detail.name || !detail.value) continue;
        await connection.query(
          'INSERT INTO wish_details (wish_id, detail_name, detail_value) VALUES (?, ?, ?)',
          [req.params.id, detail.name, detail.value]
        );
      }
    }
    await connection.commit();
    res.json({ message: 'Wish updated successfully' });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    connection.release();
  }
});

// POST /api/wishes/:id/plan (Guest planning to buy)
app.post('/api/wishes/:id/plan', async (req, res) => {
  try {
    const wishId = Number(req.params.id);
    if (!Number.isInteger(wishId) || wishId < 1) {
      return res.status(400).json({ error: 'Invalid wish ID' });
    }

    const { guest_identifier, planned_date, planned_time, remind_me } = req.body || {};
    const remindMe = remind_me === true || remind_me === 1 || remind_me === '1' ||
      (typeof remind_me === 'string' && remind_me.toLowerCase() === 'true');
    await pool.query(
      `INSERT INTO wish_activity (wish_id, guest_identifier, action_type, planned_date, planned_time, remind_me)
       VALUES (?, ?, 'planning', ?, ?, ?)`,
      [wishId, guest_identifier || 'guest_anon', planned_date || null, planned_time || null, remindMe ? 1 : 0]
    );
    res.json({ message: 'Marked as planning to buy' });
  } catch (err) {
    console.error('Failed to save guest planning activity:', err);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/wishes/:id/buy (Guest marking as bought)
app.post('/api/wishes/:id/buy', async (req, res) => {
  try {
    const wishId = Number(req.params.id);
    if (!Number.isInteger(wishId) || wishId < 1) {
      return res.status(400).json({ error: 'Invalid wish ID' });
    }

    const { guest_identifier, bought_date, bought_time, remind_me } = req.body || {};
    const remindMe = remind_me === true || remind_me === 1 || remind_me === '1' ||
      (typeof remind_me === 'string' && remind_me.toLowerCase() === 'true');
    await pool.query(
      `INSERT INTO wish_activity (wish_id, guest_identifier, action_type, bought_date, bought_time, remind_me)
       VALUES (?, ?, 'bought', ?, ?, ?)`,
      [wishId, guest_identifier || 'guest_anon', bought_date || null, bought_time || null, remindMe ? 1 : 0]
    );
    res.json({ message: 'Marked as bought' });
  } catch (err) {
    console.error('Failed to save guest bought activity:', err);
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/wishes/:id
app.delete('/api/wishes/:id', authenticateToken, async (req, res) => {
  try {
    const [result] = await pool.query(
      `DELETE w FROM wishes w
       JOIN wishlist_boards b ON b.id = w.board_id
       WHERE w.id = ? AND b.user_id = ?`,
      [req.params.id, req.user.id]
    );
    if (result.affectedRows === 0) return res.status(404).json({ error: 'Wish not found' });
    res.json({ message: 'Wish deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.use('/api', (req, res) => {
  res.status(404).json({ error: `API endpoint not found: ${req.method} ${req.path}` });
});

// Start Server
app.listen(PORT, () => {
  console.log(`WishTelle Backend API Server running on port ${PORT}`);
});
