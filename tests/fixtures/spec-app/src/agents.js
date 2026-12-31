import { Router } from "express";
import { db } from "./db.js";
import { atLeast, signedIn } from "./guard.js";

export const agents = Router();
agents.use(signedIn, atLeast("admin"));

agents.post("/", async (req, res) => {
  await db.query("UPDATE users SET role = 'agent' WHERE id = $1", [req.body.userId]);
  res.status(201).end();
});
