const parseList = (value) => (value || "")
  .split(",")
  .map((entry) => entry.trim().toLowerCase())
  .filter(Boolean);

const ADMIN_API_KEY = process.env.ADMIN_API_KEY || "";
const SERVICE_KEY = process.env.SERVICE_KEY || "";

if (ADMIN_API_KEY.length < 32 || SERVICE_KEY.length < 32) {
  throw new Error("ADMIN_API_KEY and SERVICE_KEY must be configured with at least 32 characters");
}

module.exports = {
  PORT: Number(process.env.PORT || 3001),
  PYTHON_API_URL: process.env.PYTHON_API_URL || "http://localhost:8000",
  ADMIN_API_KEY,
  SERVICE_KEY,
  WEBHOOK_ALLOWED_HOSTS: parseList(process.env.WEBHOOK_ALLOWED_HOSTS),
  RETRY_ATTEMPTS: 3,
  TIMEOUT_MS: 5000,
};
