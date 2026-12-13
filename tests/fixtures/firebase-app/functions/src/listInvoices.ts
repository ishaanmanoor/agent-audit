import { HttpsError, onCall } from "firebase-functions/v2/https";
import { invoicesFor } from "./billing";

export const listInvoices = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to continue");
  }
  return invoicesFor(request.auth.uid);
});
