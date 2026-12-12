const express = require('express');
const router = express.Router();
const db = require('../lib/db');

// Lists every user with their email and plan. Planted issue: no auth check.
router.get('/api/admin/users', async (req, res) => {
  const users = await db.query('select id, email, plan from users');
  res.json(users.rows);
});

module.exports = router;
