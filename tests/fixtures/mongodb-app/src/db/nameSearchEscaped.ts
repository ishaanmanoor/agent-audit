import escapeStringRegexp from "escape-string-regexp";
import { Customer } from "./models";

export async function searchCustomers(req) {
  const term = escapeStringRegexp(req.query.term);
  return Customer.find({ name: { $regex: term } }).limit(20);
}
