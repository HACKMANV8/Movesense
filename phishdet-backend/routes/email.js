// routes/email.js
const express = require('express');
const router = express.Router();
const emailService = require('../services/emailService');

router.post('/', async (req, res, next) => {
  try {
    const { raw, from, subject, text, html, attachments } = req.body;
    const result = await emailService.analyzeEmail(raw || { from, subject, text, html }, attachments || []);
    return res.json(result);
  } catch (err) { next(err); }
});

module.exports = router;
