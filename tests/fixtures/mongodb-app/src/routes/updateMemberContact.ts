import { Member } from "../db/models";

export async function updateMemberContact(req) {
  return Member.findByIdAndUpdate(req.params.id, {
    displayName: req.body.displayName,
    phone: req.body.phone
  }, { new: true });
}
