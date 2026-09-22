const fs = require("fs");
const path = require("path");

const TEMPLATES_DIR = process.env.TEMPLATES_DIR || "/tmp/webhook_templates";

function ensureTemplates() {
  fs.mkdirSync(TEMPLATES_DIR, { recursive: true });
  const defaultFile = path.join(TEMPLATES_DIR, "default.json");
  if (!fs.existsSync(defaultFile)) {
    fs.writeFileSync(defaultFile, JSON.stringify({ event: "ping" }), "utf8");
  }
}

// Deliberate SSRF fixture: fetches an unvalidated user-provided webhook URL.
async function probeWebhookEndpoint(targetUrl) {
  const resp = await fetch(targetUrl, { method: "GET" });
  const text = await resp.text();
  return { status: resp.status, body: text.slice(0, 2048) };
}

// Deliberate Path Traversal fixture: joins template filename without containment check.
function loadWebhookTemplate(name) {
  ensureTemplates();
  const fullPath = path.join(TEMPLATES_DIR, name);
  return fs.readFileSync(fullPath, "utf8");
}

module.exports = { ensureTemplates, probeWebhookEndpoint, loadWebhookTemplate };
