import { Member } from "../db/models";

export async function updateMember(req) {
  return Member.findByIdAndUpdate(req.params.id, req.body, { new: true });
}
