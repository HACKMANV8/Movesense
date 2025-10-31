const axios = require('axios');

const VT_API_KEY = process.env.VT_API_KEY || '';
const GSB_API_KEY = process.env.GSB_API_KEY || '';

/**
 * Example VirusTotal URL check (v3)
 * NOTE: VirusTotal v3 requires submitting the URL for analysis and then fetching analysis results.
 * For demo purposes we do a simple file lookup (if available).
 */
async function checkVirusTotalByUrl(url) {
  if (!VT_API_KEY) return null;

  try {
    // Step 1: encode URL into id (base64url) - simple approach for v3 URL /urls endpoint
    const encoded = Buffer.from(url).toString('base64url');

    // Request report for the URL
    const res = await axios.get(`https://www.virustotal.com/api/v3/urls/${encoded}`, {
      headers: { 'x-apikey': VT_API_KEY }
    });

    const data = res.data;
    // Example: check if any engine marked malicious
    const stats = data && data.data && data.data.attributes && data.data.attributes.last_analysis_stats;
    const malicious = stats ? (stats.malicious > 0) : false;
    const suspicious = stats ? (stats.suspicious > 0) : false;

    return { malicious, suspicious, raw: data };
  } catch (err) {
    // If 404 or not found, return null
    return null;
  }
}

async function checkGoogleSafeBrowsing(url) {
  if (!GSB_API_KEY) return null;
  try {
    // Google Safe Browsing v4 API expects a POST body with client info and threatEntries
    const body = {
      client: {
        clientId: "phishdet",
        clientVersion: "1.0"
      },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "POTENTIALLY_HARMFUL_APPLICATION", "UNWANTED_SOFTWARE"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }]
      }
    };

    const res = await axios.post(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${GSB_API_KEY}`, body);
    return res.data;
  } catch (err) {
    return null;
  }
}

module.exports = { checkVirusTotalByUrl, checkGoogleSafeBrowsing };
