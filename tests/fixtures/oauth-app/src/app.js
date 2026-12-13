const express = require("express");
const session = require("express-session");
const passport = require("passport");

require("./auth/github");

const app = express();
app.set("trust proxy", 1);
app.use(express.json());
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: true, sameSite: "lax", maxAge: 8 * 60 * 60 * 1000 },
  })
);
app.use(passport.initialize());
app.use(passport.session());

app.use(require("./routes/signin"));
app.use(require("./routes/callback"));
app.use(require("./routes/partners"));
app.use(require("./routes/mobile"));
app.use(require("./routes/devices"));
app.use("/api", require("./routes/api"));

app.listen(process.env.PORT || 3000);
