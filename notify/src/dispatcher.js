const axios = require("axios");
const config = require("./config");

async function dispatch(webhook, payload) {
  for (let attempt = 1; attempt <= config.RETRY_ATTEMPTS; attempt += 1) {
    try {
      await axios.post(webhook.url, payload, {
        timeout: config.TIMEOUT_MS,
        maxRedirects: 0,
        maxContentLength: 1024 * 1024,
        maxBodyLength: 1024 * 1024,
        headers: {
          "Content-Type": "application/json",
          "X-Service-Key": config.SERVICE_KEY,
        },
      });
      return { webhookId: webhook.id, success: true, attempt };
    } catch (err) {
      if (attempt === config.RETRY_ATTEMPTS) {
        return { webhookId: webhook.id, success: false, error: err.code || "delivery_failed", attempt };
      }
    }
  }
  return { webhookId: webhook.id, success: false, error: "delivery_failed" };
}

module.exports = { dispatch };
