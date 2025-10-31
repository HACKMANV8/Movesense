// tools/enrich_geo.js
const { MongoClient } = require('mongodb');
const dns = require('dns').promises;
const fetch = (...args) => import('node-fetch').then(m => m.default(...args));

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017';
const DB = process.env.MONGO_DB || 'phishdet';

async function domainFromUrl(u) {
  try {
    const parsed = new URL(u);
    return parsed.hostname;
  } catch (e) {
    // try add http
    try {
      const parsed = new URL('http://' + u);
      return parsed.hostname;
    } catch (e2) {
      return null;
    }
  }
}

async function enrich() {
  const client = new MongoClient(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true });
  await client.connect();
  const db = client.db(DB);
  const coll = db.collection('incidents');

  // find incidents missing geo
  const cursor = coll.find({ $or: [{ geo: { $exists: false } }, { 'geo.lat': null }, { 'geo.lon': null }] }).limit(500);
  let updated = 0;
  while (await cursor.hasNext()) {
    const doc = await cursor.next();
    const candidate = doc.meta && doc.meta.url ? doc.meta.url : (doc.details && doc.details.urls && doc.details.urls[0] && doc.details.urls[0].url ? doc.details.urls[0].url : null);
    if (!candidate) continue;
    const domain = await domainFromUrl(candidate);
    if (!domain) continue;
    try {
      // resolve IP (first A record)
      const addrs = await dns.resolve4(domain).catch(() => []);
      if (!addrs || addrs.length === 0) continue;
      const ip = addrs[0];
      // use ip-api.com for quick geo (free for non-heavy use)
      const res = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,regionName,city,lat,lon,query`);
      const json = await res.json();
      if (json && json.status === 'success' && json.lat && json.lon) {
        await coll.updateOne({ _id: doc._id }, { $set: { geo: { lat: json.lat, lon: json.lon }, 'meta._resolvedIP': ip, 'meta._geoSource': 'ip-api' } });
        updated++;
        console.log('Updated', doc._id.toString(), domain, ip, json.lat, json.lon);
      }
    } catch (e) {
      console.warn('Error enriching', doc._id && doc._id.toString(), e && e.message);
    }
  }

  console.log('Done. Updated', updated, 'documents.');
  await client.close();
}

enrich().catch(err => { console.error(err); process.exit(1); });
