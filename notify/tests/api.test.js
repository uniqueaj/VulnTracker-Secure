process.env.ADMIN_API_KEY = process.env.ADMIN_API_KEY || "test-admin-api-key-at-least-32-characters";
process.env.SERVICE_KEY = process.env.SERVICE_KEY || "test-service-api-key-at-least-32-characters";
process.env.WEBHOOK_ALLOWED_HOSTS = process.env.WEBHOOK_ALLOWED_HOSTS || "hooks.example.com";

const test = require("node:test");
const assert = require("node:assert/strict");
const app = require("../src/index");
const config = require("../src/config");

const BASE_URL = `http://localhost:${config.PORT}`;
const ADMIN = { "X-Admin-Key": config.ADMIN_API_KEY };
const SERVICE = { "X-Service-Key": config.SERVICE_KEY };
let server;

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(config.PORT, resolve);
  });
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

async function request(path, { method = "GET", body, headers = {} } = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...headers },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

const post = (path, body, headers = {}) => request(path, { method: "POST", body, headers });
const get = (path, headers = {}) => request(path, { headers });
const del = (path, headers = {}) => request(path, { method: "DELETE", headers });

test("GET /health returns ok", async () => {
  const { status, body } = await get("/health");
  assert.equal(status, 200);
  assert.equal(body.status, "ok");
});

test("webhook management requires admin authentication", async () => {
  const response = await post("/webhooks", {
    url: "https://hooks.example.com/hook",
    events: ["scan.created"],
  });
  assert.equal(response.status, 401);
});

test("POST /webhooks registers an allowlisted HTTPS webhook", async () => {
  const { status, body } = await post("/webhooks", {
    url: "https://hooks.example.com/hook",
    events: ["scan.created"],
  }, ADMIN);
  assert.equal(status, 201);
  assert.ok(body.id);
  assert.equal(body.url, "https://hooks.example.com/hook");
});

test("POST /webhooks rejects non-HTTPS destinations", async () => {
  const { status } = await post("/webhooks", {
    url: "http://hooks.example.com/hook",
    events: ["scan.created"],
  }, ADMIN);
  assert.equal(status, 400);
});

test("POST /webhooks rejects unapproved destinations", async () => {
  const { status } = await post("/webhooks", {
    url: "https://127.0.0.1/admin",
    events: ["scan.created"],
  }, ADMIN);
  assert.equal(status, 400);
});

test("POST /webhooks rejects empty or unsupported events", async () => {
  const empty = await post("/webhooks", { url: "https://hooks.example.com", events: [] }, ADMIN);
  const unsupported = await post("/webhooks", { url: "https://hooks.example.com", events: ["anything"] }, ADMIN);
  assert.equal(empty.status, 400);
  assert.equal(unsupported.status, 400);
});

test("GET /webhooks lists registered webhooks for an administrator", async () => {
  const { status, body } = await get("/webhooks", ADMIN);
  assert.equal(status, 200);
  assert.ok(Array.isArray(body.webhooks));
});

test("DELETE /webhooks/:id removes a webhook", async () => {
  const { body } = await post("/webhooks", {
    url: "https://hooks.example.com/delete",
    events: ["scan.updated"],
  }, ADMIN);
  const { status } = await del(`/webhooks/${body.id}`, ADMIN);
  assert.equal(status, 204);
});

test("DELETE /webhooks/:id returns 404 for unknown id", async () => {
  const { status } = await del("/webhooks/non-existent-id", ADMIN);
  assert.equal(status, 404);
});

test("POST /notify requires service authentication", async () => {
  const { status } = await post("/notify", { event: "scan.created", payload: { id: 1 } });
  assert.equal(status, 401);
});

test("POST /notify validates event and payload", async () => {
  const missing = await post("/notify", { event: "scan.created" }, SERVICE);
  const unsupported = await post("/notify", { event: "unknown", payload: {} }, SERVICE);
  assert.equal(missing.status, 400);
  assert.equal(unsupported.status, 400);
});
