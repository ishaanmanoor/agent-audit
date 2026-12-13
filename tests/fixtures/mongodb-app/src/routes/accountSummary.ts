import { Account } from "../models/Account";

export async function accountSummary(req) {
  return Account.findById(req.params.id).select("displayName createdAt");
}
