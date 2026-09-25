const express = require("express");
const webhookRouter = require("./routes/webhooks");
const { ensureTemplates } = require("./services/fetch_service");

const app = express();
app.use(express.json());
ensureTemplates();

function healthCheck(_req, res) {
  res.json({ status: "ok" });
}

app.get("/health", healthCheck);
app.use("/api/webhooks", webhookRouter);

const port = Number(process.env.PORT || 5000);
app.listen(port, "0.0.0.0");
