import { Customer } from "./models";

export async function searchCustomers(req) {
  return Customer.find({ name: { $regex: req.query.term } });
}
