const express = require("express");
const cors = require("cors");

const app = express();
app.use(cors({ origin: process.env.CORS_ORIGIN || "*", credentials: true }));

const reportOrigin = process.env.REPORT_ORIGIN;
if (!reportOrigin) throw new Error("REPORT_ORIGIN must be set");
app.use("/reports", cors({ origin: reportOrigin }));

const showStack = process.env.NODE_ENV !== "production";
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: showStack ? err.stack : undefined });
});

module.exports = app;
