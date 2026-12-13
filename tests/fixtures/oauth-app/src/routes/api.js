const express = require("express");
const db = require("../db");
const { requireScope } = require("../auth/tokens");

const router = express.Router();

router.get("/orders", requireScope("orders:read"), async (req, res) => {
  res.json(await db.orders.find({ customerSubject: req.token.sub }));
});

module.exports = router;
