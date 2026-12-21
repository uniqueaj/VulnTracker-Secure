const express = require("express");
const crypto = require("node:crypto");
const net = require("node:net");
const { v4: uuidv4 } = require("uuid");
const { dispatch } = require("./dispatcher");
const config = require("./config");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "32kb", strict: true }));

// In-memory webhook registry: suitable only for this prototype.
const webhooks = new Map();

function safeEqual(provided, expected) {
  if (typeof provided !== "string" || !expected) return false;
  const left = Buffer.from(provided);
  const right = Buffer.from(expected);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function requireAdmin(req, res, next) {
  if (!safeEqual(req.get("X-Admin-Key"), config.ADMIN_API_KEY)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}

function requireService(req, res, next) {
  if (!safeEqual(req.get("X-Service-Key"), config.SERVICE_KEY)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}

function validateWebhookUrl(value) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return "url must be a valid absolute URL";
  }

  if (parsed.protocol !== "https:") return "webhook URL must use HTTPS";
  if (parsed.username || parsed.password) return "webhook URL must not contain credentials";
  if (parsed.port && parsed.port !== "443") return "webhook URL must use the default HTTPS port";
  const hostname = parsed.hostname.toLowerCase();
  if (net.isIP(hostname) || hostname === "localhost" || hostname.endsWith(".localhost")) {
    return "webhook URL host is not allowed";
  }
  if (!config.WEBHOOK_ALLOWED_HOSTS.includes(hostname)) {
    return "webhook URL host is not on WEBHOOK_ALLOWED_HOSTS";
  }
  return null;
}

// Register a webhook endpoint. Only an administrator may manage destinations.
app.post("/webhooks", requireAdmin, (req, res) => {
  const { url, events, metadata } = req.body || {};
  if (!url) return res.status(400).json({ error: "url is required" });
  const urlError = validateWebhookUrl(url);
  if (urlError) return res.status(400).json({ error: urlError });
  if (!Array.isArray(events) || events.length === 0 ||
      events.some((event) => !["scan.created", "scan.updated"].includes(event))) {
    return res.status(400).json({ error: "events must contain supported event names" });
  }
  if (metadata !== undefined && (metadata === null || typeof metadata !== "object" || Array.isArray(metadata))) {
    return res.status(400).json({ error: "metadata must be an object" });
  }

  const webhook = {
    id: uuidv4(),
    url,
    events,
    metadata: metadata || {},
    createdAt: new Date().toISOString(),
  };
  webhooks.set(webhook.id, webhook);
  return res.status(201).json(webhook);
});

app.get("/webhooks", requireAdmin, (req, res) => {
  return res.json({ webhooks: Array.from(webhooks.values()), count: webhooks.size });
});

app.delete("/webhooks/:id", requireAdmin, (req, res) => {
  if (!webhooks.has(req.params.id)) {
    return res.status(404).json({ error: "Webhook not found" });
  }
  webhooks.delete(req.params.id);
  return res.status(204).send();
});

// Only the trusted Python API may trigger notification dispatch.
app.post("/notify", requireService, async (req, res, next) => {
  try {
    const { event, payload } = req.body || {};
    if (!["scan.created", "scan.updated"].includes(event) || !payload || typeof payload !== "object") {
      return res.status(400).json({ error: "A supported event and payload object are required" });
    }
    const matching = Array.from(webhooks.values()).filter((webhook) => webhook.events.includes(event));
    const results = await Promise.all(
      matching.map((webhook) => dispatch(webhook, { event, payload, timestamp: new Date().toISOString() }))
    );
    return res.json({ event, dispatched: matching.length, results });
  } catch (error) {
    return next(error);
  }
});

app.get("/health", (req, res) => {
  return res.json({ status: "ok", service: "vulntracker-notify" });
});

app.use((err, req, res, next) => {
  // Do not expose stack traces or internal error details to callers.
  console.error("Notification request failed:", err.name || "Error");
  return res.status(500).json({ error: "Internal server error" });
});

if (require.main === module) {
  app.listen(config.PORT, () => {
    console.log(`Notification service listening on port ${config.PORT}`);
  });
}

module.exports = app;
