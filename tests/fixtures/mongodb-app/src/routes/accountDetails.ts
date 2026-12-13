import { Account } from "../models/Account";

export async function accountDetails(req) {
  const account = await Account.findById(req.params.id);
  return account;
}
