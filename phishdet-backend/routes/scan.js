// routes/scan.js
const express = require('express');
const router = express.Router();
const scanService = require('../services/scanService');

// POST /api/scan/url
router.post('/url', async (req, res, next) => {
  try {
    const { url } = req.body;
    if (!url) return res.status(400).json({ error: 'Missing url' });
    const result = await scanService.analyzeURL(url);
    return res.json(result);
  } catch (err) { next(err); }
});

// POST /api/scan/text (optional forward)
router.post('/text', async (req, res, next) => {
  try {
    const { text } = req.body;
    if (!text) return res.status(400).json({ error: 'Missing text' });
    const result = await scanService.analyzeText(text);
    return res.json(result);
  } catch (err) { next(err); }
});

module.exports = router;
