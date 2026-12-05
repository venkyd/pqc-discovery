const jwt = require("jsonwebtoken");

function issue(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: "ES256", expiresIn: "1h" });
}

module.exports = { issue };
