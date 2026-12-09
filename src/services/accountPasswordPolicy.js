const MIN_ACCOUNT_PASSWORD_LENGTH = 16;
const PUBLISHED_SAMPLE_PASSWORDS = ["admin123", "user123"];

function isPublishedSamplePassword(password) {
  return typeof password === "string" && PUBLISHED_SAMPLE_PASSWORDS.includes(password);
}

function isAccountPasswordAllowed(password) {
  return typeof password === "string"
    && password.length >= MIN_ACCOUNT_PASSWORD_LENGTH
    && !isPublishedSamplePassword(password);
}

module.exports = {
  PUBLISHED_SAMPLE_PASSWORDS,
  isAccountPasswordAllowed,
  isPublishedSamplePassword,
};
