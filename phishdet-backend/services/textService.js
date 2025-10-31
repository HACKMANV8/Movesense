// services/textService.js
const scanService = require('./scanService');

async function analyzeTextContent(text) {
  // basic phishing keywords
  const indicators = [];
  const lowered = text.toLowerCase();
  const phishingKeywords = ['verify account', 'update payment', 'confirm account', 'click here', 'reset password', 'urgent', 'you have won', 'congratulations', 'your account has been suspended'];
  phishingKeywords.forEach(k => { if (lowered.includes(k)) indicators.push(`keyword:${k}`); });

  // detect shortlinks and expand
  const urlRegex = /https?:\/\/[^\s'"]+/g;
  const urls = (text.match(urlRegex) || []).slice(0, 8);
  const urlResults = [];
  for (const u of urls) {
    const r = await scanService.analyzeURL(u);
    urlResults.push({ url: u, result: r });
    if (r.verdict === 'phishing') indicators.push('embedded-phishing-url');
  }

  let score = Math.min(100, indicators.length * 15 + (urlResults.some(r => r.result.verdict === 'phishing') ? 30 : 0));
  let verdict = 'safe';
  if (score >= 70) verdict = 'phishing';
  else if (score >= 40) verdict = 'suspicious';

  return { verdict, confidence: Math.max(30, score), indicators, urlResults };
}

module.exports = { analyzeText: analyzeTextContent };
