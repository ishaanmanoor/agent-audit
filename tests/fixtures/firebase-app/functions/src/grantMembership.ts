import { HttpsError, onCall } from "firebase-functions/v2/https";
import { assignMemberRole } from "./members";

export const grantMembership = onCall(async (request) => {
  if (!request.auth || request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "An administrator account is required");
  }
  return assignMemberRole(request.data.userId, request.data.role);
});
