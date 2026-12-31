import jwt from "jsonwebtoken";

const RANK = { user: 1, agent: 2, admin: 3 };

export function signedIn(req, res, next) {
  try {
    const raw = (req.get("authorization") || "").replace(/^Bearer /, "");
    req.user = jwt.verify(raw, process.env.JWT_SECRET, { algorithms: ["HS256"] });
    next();
  } catch {
    res.status(401).end();
  }
}

export function atLeast(role) {
  return (req, res, next) => (RANK[req.user?.role] >= RANK[role] ? next() : res.status(403).end());
}
