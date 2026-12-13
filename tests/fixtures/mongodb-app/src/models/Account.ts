import { model, Schema } from "mongoose";

const accountSchema = new Schema({
  tenantId: String,
  displayName: String,
  passwordHash: String,
  recoveryToken: String
});

export const Account = model("Account", accountSchema);
