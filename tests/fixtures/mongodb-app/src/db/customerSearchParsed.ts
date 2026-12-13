import { z } from "zod";
import { customers } from "./client";

const searchSchema = z.object({ email: z.string().email() });

export async function findCustomers(req) {
  const filters = searchSchema.parse(req.body);
  return customers.find({ email: filters.email });
}
