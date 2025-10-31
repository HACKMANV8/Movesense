// services/threatIntel.js
const axios = require('axios');
const cron = require('node-cron');

// In-memory store (replace with Redis/Mongo in prod)
let feedCache = {
  urls: new Map(), // url -> { source, firstSeen, lastSeen, metadata }
};

// Example poller for URLhaus
async function fetchUrlHaus() {
  try {
    const res = await axios.get('https://urlhaus.abuse.ch/downloads/text/', { timeout: 15000 });
    // response is newline-separated lines: url | date | malware | ...
    const lines = (res.data || '').split('\n').filter(Boolean);
    lines.forEach(line => {
      const url = line.split('\t')[0];
      if (!feedCache.urls.has(url)) {
        feedCache.urls.set(url, { source: 'urlhaus', firstSeen: Date.now(), lastSeen: Date.now() });
      } else {
        const obj = feedCache.urls.get(url);
        obj.lastSeen = Date.now();
      }
    });
    return true;
  } catch (e) {
    return false;
  }
}

// Start pollers (call this from server start)
function startPollers(broadcaster = null) {
  // initial
  fetchUrlHaus().then(() => broadcastNew());
  // schedule every 10 minutes
  cron.schedule('*/10 * * * *', async () => {
    await fetchUrlHaus();
    broadcastNew(broadcaster);
  });
}

function broadcastNew(broadcaster) {
  if (!broadcaster) return;
  // Build small array of recent items
  const recent = [];
  for (const [url,meta] of feedCache.urls) {
    if ((Date.now() - meta.firstSeen) < 1000 * 60 * 60 * 24) { // seen in last 24h
      recent.push({ url, source: meta.source, firstSeen: meta.firstSeen });
    }
    if (recent.length >= 200) break;
  }
  if (recent.length) broadcaster('threats:update', recent);
}

function isUrlKnownBad(url) {
  return feedCache.urls.has(url);
}

module.exports = { startPollers, isUrlKnownBad, fetchUrlHaus };
