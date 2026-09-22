const express = require("express");
const { probeWebhookEndpoint, loadWebhookTemplate } = require("../services/fetch_service");

const router = express.Router();

function authMiddleware(req, res, next) {
  const token = req.headers["x-auth-token"];
  if (token !== "token-alice" && token !== "token-bob") {
    return res.status(401).json({ error: "unauthorized" });
  }
  req.user = token === "token-alice" ? "alice" : "bob";
  return next();
}

async function handleWebhookTest(req, res) {
  const targetUrl = (req.body && req.body.url) || "";
  if (!targetUrl) {
    return res.status(400).json({ error: "url required" });
  }
  try {
    const result = await probeWebhookEndpoint(targetUrl);
    return res.json(result);
  } catch (err) {
    return res.status(502).json({ error: String(err) });
  }
}

function handleGetTemplate(req, res) {
  const name = String(req.query.name || "default.json");
  try {
    const content = loadWebhookTemplate(name);
    return res.json({ name, content });
  } catch (err) {
    return res.status(404).json({ error: String(err) });
  }
}

router.post("/test", authMiddleware, handleWebhookTest);
router.get("/template", authMiddleware, handleGetTemplate);

module.exports = router;
