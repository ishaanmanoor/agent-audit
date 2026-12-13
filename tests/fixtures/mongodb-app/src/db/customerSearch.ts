import { customers } from "./client";

export async function findCustomers(req) {
  return customers.find(req.body.filter);
}
