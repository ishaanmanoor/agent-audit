import { Router } from "express";
import { db } from "./db.js";
import { atLeast, signedIn } from "./guard.js";

export const tickets = Router();
tickets.use(signedIn);

tickets.get("/:id", async (req, res) => {
  const found = await db.query("SELECT id, title, body FROM tickets WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.sub]);
  if (!found.rowCount) return res.status(404).end();
  res.json(found.rows[0]);
});

tickets.patch("/:id", atLeast("agent"), async (req, res) => {
  await db.query("UPDATE tickets SET answer = $1 WHERE id = $2", [String(req.body.answer), req.params.id]);
  res.status(204).end();
});

tickets.delete("/:id", async (req, res) => {
  await db.query("DELETE FROM tickets WHERE id = $1", [req.params.id]);
  res.status(204).end();
});
