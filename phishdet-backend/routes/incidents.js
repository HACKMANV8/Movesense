const express = require('express');
const router = express.Router();
const { connect } = require('../utils/db');

router.get('/recent', async (req, res, next) => {
  try {
    const db = await connect();
    const docs = await db.collection('incidents').find({}).sort({ firstSeen:-1 }).limit(500).toArray();
    res.json(docs);
  } catch (err) { next(err); }
});

module.exports = router;
