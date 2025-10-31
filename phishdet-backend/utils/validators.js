const validator = require('validator');

function isValidUrl(url) {
  if (!url) return false;
  try {
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
    return validator.isURL(url, { require_protocol: true });
  } catch {
    return false;
  }
}

module.exports = { isValidUrl };
