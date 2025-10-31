// utils/db.js
const { MongoClient } = require('mongodb');

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017';
const DB_NAME = process.env.MONGO_DB || 'phishdet';

const client = new MongoClient(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true });

let db = null;

async function connect() {
  if (!db) {
    await client.connect();
    db = client.db(DB_NAME);
    console.log('✅ Connected to MongoDB:', MONGO_URI, 'DB:', DB_NAME);
  }
  return db;
}

module.exports = { connect, client };

