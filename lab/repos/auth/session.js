// Session cookies, encrypted with a 128-bit key.
const crypto = require("crypto");

function seal(key, iv, text) {
  const cipher = crypto.createCipheriv("aes-128-cbc", key, iv);
  return Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
}

module.exports = { seal };
