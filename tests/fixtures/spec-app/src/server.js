import express from "express";
import { agents } from "./agents.js";
import { db } from "./db.js";
import { atLeast, signedIn } from "./guard.js";
import { tickets } from "./tickets.js";

const app = express();
app.disable("x-powered-by");
app.use(express.json());

app.get("/api/health", (req, res) => res.json({ up: true }));

app.get("/api/log", signedIn, atLeast("agent"), async (req, res) => {
  const log = await db.query("SELECT id, title, created_at FROM tickets ORDER BY created_at DESC LIMIT 500");
  res.json(log.rows);
});

app.use("/api/tickets", tickets);
app.use("/api/agents", agents);

app.listen(process.env.PORT || 3000);
