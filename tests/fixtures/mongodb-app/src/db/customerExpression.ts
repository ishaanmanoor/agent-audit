import { customers } from "./client";

export async function findCustomers(req) {
  return customers.find({ $where: req.query.expression });
}
