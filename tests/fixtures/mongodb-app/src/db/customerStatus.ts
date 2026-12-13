import { customers } from "./client";

export async function activeCustomers() {
  return customers.find({ status: "active" });
}
