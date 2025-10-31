const validator = require('validator');
const thirdParty = require('./thirdParty');

/**
 * analyzeURL(url)
 * returns:
 *  {
 *    verdict: 'safe' | 'suspicious' | 'phishing',
 *    confidence: 0-100,
 *    indicators: ['ip-host', 'long-url', ...],
 *    details: {...}
 *  }
 */

const { connect } = require('../utils/db');

async function saveIncidentNative(doc) {
  try {
    const db = await connect();
    await db.collection('incidents').insertOne(doc);
    console.log('✅ Incident saved to DB', doc.meta?.url || '', doc.verdict);
  } catch (err) {
    console.error('Failed to save incident:', err.message);
  }
}

async function analyzeURL(inputUrl) {
  const url = normalizeUrl(inputUrl);
  const indicators = [];

  // Validate proper URL
  if (!url) {
    return { verdict: 'suspicious', confidence: 60, indicators: ['invalid-url'], details: { original: inputUrl } };
  }

  try {
    const parsed = new URL(url);

    // Heuristics
    // 1) IP address as host
    if (validator.isIP(parsed.hostname)) indicators.push('ip-host');

    // 2) @ symbol in path or auth
    if (url.includes('@')) indicators.push('at-symbol');

    // 3) long URL
    if (url.length > 100) indicators.push('long-url');

    // 4) many hyphens or suspicious subdomains
    const hyphenCount = (parsed.hostname.match(/-/g) || []).length;
    if (hyphenCount >= 3) indicators.push('many-hyphens');

    // 5) uncommon TLD (simple list)
    const suspiciousTlds = ['xyz', 'top', 'club', 'icu', 'pw', 'gq'];
    const parts = parsed.hostname.split('.');
    const tld = parts[parts.length - 1].toLowerCase();
    if (suspiciousTlds.includes(tld)) indicators.push('uncommon-tld');

    // 6) suspicious characters like suspicious percent encoding in host
    if (/%[0-9A-Fa-f]{2}/.test(parsed.hostname)) indicators.push('encoded-host');

    // 7) looks suspicious if path contains /login or /secure and domain doesn't match known brand (simple)
    if (/\/login|\/signin|\/secure|\/account/i.test(parsed.pathname)) indicators.push('login-path');

    // Score baseline
    let score = 50; // 0 safe - 100 malicious
    score += indicators.length * 8;

    // If domain is IP -> raise
    if (indicators.includes('ip-host')) score += 10;

    // Add third-party enrichment if API key exists
    let vtResult = null;
    try {
      vtResult = await thirdParty.checkVirusTotalByUrl(url);
      if (vtResult && vtResult.malicious) {
        indicators.push('virustotal-malicious');
        score += 30;
      } else if (vtResult && vtResult.suspicious) {
        indicators.push('virustotal-suspicious');
        score += 15;
      }
    } catch (e) {
      // no API key or API error: ignore, keep heuristics
    }

    // Normalize score to 0-100
    if (score < 0) score = 0;
    if (score > 100) score = 100;

    // Decide verdict
    let verdict = 'safe';
    if (score >= 75) verdict = 'phishing';
    else if (score >= 50) verdict = 'suspicious';
    else verdict = 'safe';

    const confidence = Math.round((100 - Math.abs(50 - score)) ); // quick convert to confidence (example)
    return {
      verdict,
      confidence: Math.min(100, Math.max(30, confidence)),
      indicators,
      details: {
        url,
        heuristicsScore: score,
        virustotal: vtResult || null
      }
    };
  } catch (err) {
    return { verdict: 'suspicious', confidence: 50, indicators: ['parse-error'], details: { error: err.message } };
  }
}

function normalizeUrl(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let candidate = raw.trim();
  // if not starting with http(s) add https
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = 'https://' + candidate;
  }
  // very basic validation
  if (!validator.isURL(candidate, { require_protocol: true })) return null;
  return candidate;
}

/* Simple text analysis: look for phishing keywords and suspicious shortlinks */
async function analyzeText(text) {
  const indicators = [];
  const lowered = text.toLowerCase();

  const phishingKeywords = ['verify account', 'update payment', 'confirm account', 'click here', 'reset password', 'urgent', 'you have won', 'congratulations'];
  phishingKeywords.forEach(k => { if (lowered.includes(k)) indicators.push(`keyword:${k}`); });

  // find URLs in text (simple regex)
  const urlRegex = /https?:\/\/[^\s'"]+/g;
  const urls = (text.match(urlRegex) || []).slice(0, 5);

  const urlResults = [];
  for (const u of urls) {
    const r = await analyzeURL(u);
    urlResults.push({ url: u, result: r });
    if (r.verdict === 'phishing') indicators.push('embedded-phishing-url');
  }

  const score = Math.min(100, indicators.length * 10 + (urlResults.some(r => r.result.verdict === 'phishing') ? 30 : 0));

  let verdict = 'safe';
  if (score >= 70) verdict = 'phishing';
  else if (score >= 40) verdict = 'suspicious';

  return {
    verdict,
    confidence: Math.min(100, Math.max(35, score)),
    indicators,
    urlResults
  };
}

module.exports = { analyzeURL, analyzeText };
