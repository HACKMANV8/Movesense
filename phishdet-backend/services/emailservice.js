// services/emailService.js (improved heuristics + stronger scoring)
const { simpleParser } = require('mailparser');
const dns = require('dns').promises;
const validator = require('validator');
const scanService = require('./scanService'); // must export analyzeURL
const url = require('url');

const SHORTENERS = ['bit.ly','goo.gl','t.co','tinyurl.com','ow.ly','bitly.com','buff.ly','is.gd','tiny.cc'];

function isShortener(hostname) {
  if (!hostname) return false;
  return SHORTENERS.some(s => hostname.includes(s));
}

function containsIPAddress(u) {
  try {
    const parsed = new URL(u);
    // IPv4 digits in hostname or numeric-host forms
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) || /\[?\d{1,3}(:\d+)?\]?/.test(parsed.hostname);
  } catch (e) { return false; }
}

function extractUrls(str) {
  if (!str) return [];
  const regex = /https?:\/\/[^\s'"]+|www\.[^\s'"]+/g;
  return (str.match(regex) || []).map(u => (u.startsWith('http') ? u : 'http://' + u));
}

function stripHtml(html) {
  if (!html) return '';
  return html.replace(/<[^>]*>/g, ' ');
}

// Compute domain similarity score (simple)
function domainSimilarity(address, displayName) {
  if (!address || !displayName) return 0;
  const domain = address.split('@')[1] || '';
  const dn = displayName.toLowerCase();
  if (dn.includes(domain.split('.')[0])) return 0; // similar
  return 1; // mismatch
}

async function analyzeEmail(rawOrObj, attachments = []) {
  // Accept raw MIME string or convenience object
  let parsed;
  try {
    if (typeof rawOrObj === 'string' || Buffer.isBuffer(rawOrObj)) {
      parsed = await simpleParser(rawOrObj);
    } else if (rawOrObj && typeof rawOrObj === 'object') {
      parsed = {
        from: rawOrObj.from ? { value: [{ address: rawOrObj.from, name: rawOrObj.fromName || '' }] } : null,
        subject: rawOrObj.subject || '',
        text: rawOrObj.text || '',
        html: rawOrObj.html || '',
        headers: new Map()
      };
    } else {
      return { verdict: 'suspicious', confidence: 40, indicators: ['no-input'], details: { error: 'No input' } };
    }
  } catch (err) {
    return { verdict: 'suspicious', confidence: 45, indicators: ['parse-error'], details: { error: err.message } };
  }

  const indicators = [];
  const fromVal = parsed.from && parsed.from.value && parsed.from.value[0] ? parsed.from.value[0] : null;
  const from = fromVal ? fromVal.address : null;
  const displayName = fromVal ? (fromVal.name || '') : '';
  const subject = parsed.subject || '';
  const text = (parsed.text || '') + ' ' + (parsed.html ? stripHtml(parsed.html) : '');

  // Heuristics / signals (stronger weights)
  // 1) Phishing keywords (strong)
  if (/verify|reset password|account suspended|confirm your account|urgent action required|update billing|verify your account|login to your account/i.test(subject + ' ' + text)) {
    indicators.push('phishing-keywords');
  }

  // 2) Display name vs from domain mismatch (suspicious)
  if (domainSimilarity(from, displayName)) indicators.push('display-name-mismatch');

  // 3) missing from or weird from
  if (!from) indicators.push('no-from-header');

  // 4) extract urls & analyze each
  const urls = Array.from(new Set(extractUrls(text + ' ' + (parsed.html || '')))).slice(0, 20);
  const urlResults = [];
  let embeddedPhishingFound = false;
  for (const u of urls) {
    try {
      const r = await scanService.analyzeURL(u);
      urlResults.push({ url: u, result: r });
      // signal: if url analyzer returns phishing -> strong indicator
      if (r && (r.verdict === 'phishing' || r.verdict === 'suspicious')) {
        indicators.push('embedded-phishing-url');
        if (r.verdict === 'phishing') embeddedPhishingFound = true;
      }

      // shortener or ip-in-url
      try {
        const host = new URL(u).hostname;
        if (isShortener(host)) indicators.push('shortened-link');
        if (containsIPAddress(u)) indicators.push('ip-in-url');
      } catch(e){ /* ignore */ }
    } catch (e) {
      // ignore per-url errors
    }
  }

  // 5) SPF/DMARC presence (best-effort)
  if (from) {
    const domain = from.split('@')[1];
    if (domain) {
      try {
        const txts = await dns.resolveTxt(domain);
        const txtString = txts.map(t => t.join('')).join(' ');
        if (!/v=spf1/i.test(txtString)) indicators.push('no-spf');
      } catch (e) { indicators.push('no-spf'); }

      try {
        const dmarc = await dns.resolveTxt(`_dmarc.${domain}`);
        const dmarcTxt = dmarc.map(t => t.join('')).join(' ');
        if (!/v=DMARC1/i.test(dmarcTxt)) indicators.push('no-dmarc');
      } catch (e) { indicators.push('no-dmarc'); }
    }
  } else {
    indicators.push('no-from-header');
  }

  // 6) attachments: executable attachments
  if (attachments && attachments.length) {
    for (const a of attachments) {
      if (/(\.exe|\.msi|\.bat|\.vbs|\.scr)$/i.test(a.filename || '') || /application\/x-msdownload|application\/octet-stream/.test(a.mimetype || '')) {
        indicators.push('suspicious-attachment');
      }
    }
  }

  // 7) reply-to vs from mismatch (if header present)
  try {
    const replyTo = parsed.replyTo && parsed.replyTo.value && parsed.replyTo.value[0] ? parsed.replyTo.value[0].address : null;
    if (replyTo && from && replyTo.split('@')[1] !== from.split('@')[1]) indicators.push('replyto-from-mismatch');
  } catch (e) { /* ignore */ }

  // SCORING: heavier weights
  // base = 30, then add:
  // phishing-keywords +30
  // embedded-phishing-url +40 (if url verdict phishing) or +20 if suspicious
  // no-spf/no-dmarc +10 each
  // shortener/ip-in-url +10
  // display-name/replyto mismatch +15
  // suspicious attachment +20

  let score = 30;
  if (indicators.includes('phishing-keywords')) score += 30;
  if (embeddedPhishingFound) score += 40;
  // add incremental for embedded suspiciouss
  if (!embeddedPhishingFound && indicators.includes('embedded-phishing-url')) score += 20;
  if (indicators.includes('no-spf')) score += 10;
  if (indicators.includes('no-dmarc')) score += 10;
  if (indicators.includes('shortened-link')) score += 10;
  if (indicators.includes('ip-in-url')) score += 15;
  if (indicators.includes('display-name-mismatch')) score += 15;
  if (indicators.includes('replyto-from-mismatch')) score += 15;
  if (indicators.includes('suspicious-attachment')) score += 20;

  // clamp
  score = Math.max(0, Math.min(100, score));

  let verdict = 'safe';
  if (score >= 80) verdict = 'phishing';
  else if (score >= 50) verdict = 'suspicious';

  const confidence = Math.round(score);

  return {
    verdict,
    confidence,
    indicators: Array.from(new Set(indicators)),
    details: {
      from,
      subject,
      urls: urlResults,
      attachments: attachments || []
    }
  };
}

module.exports = { analyzeEmail };
