import { HttpsError, onCall } from "firebase-functions/v2/https";
import { assignMemberRole } from "./members";

export const changeMembership = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Sign in to continue");
  }
  return assignMemberRole(request.data.userId, request.data.role);
});
