const express = require("express");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const { requireUser, requireStaff } = require("./clients");

const app = express();
app.use(express.json({ limit: "20kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: "lax" },
}));

const perUser = rateLimit({ windowMs: 60000, limit: 10, keyGenerator: (req) => String(req.session.user.id) });

app.use("/welcome", require("./welcome"));
app.use("/assistant", requireUser, perUser, require("./assistant"));
app.use("/account", requireUser, perUser, require("./account"));
app.use("/go", requireUser, perUser, require("./navigate"));
app.use("/help", requireUser, perUser, require("./topics"));
app.use("/reports", requireStaff, perUser, require("./reports"));
app.use("/metrics", requireStaff, perUser, require("./metrics"));

app.listen(process.env.PORT || 3000);
