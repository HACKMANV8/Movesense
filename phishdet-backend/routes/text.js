// routes/text.js (robust logging + defensive)
const express = require('express');
const router = express.Router();
const textService = require('../services/textService');

router.post('/', async (req, res, next) => {
  try {
    // debug: log headers/body when body is missing
    if (!req.body || Object.keys(req.body).length === 0) {
      console.warn('[/api/scan/text] empty body — headers:', req.headers);
      return res.status(400).json({ error: 'Empty request body. Send JSON: { "text": "..." } with Content-Type: application/json' });
    }

    const { text } = req.body;
    if (!text) return res.status(400).json({ error: 'Missing "text" field in request body' });

    const result = await textService.analyzeText(text);
    return res.json(result);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
