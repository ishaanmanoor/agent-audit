import { doc, updateDoc } from "firebase/firestore";
import { db } from "./firebase";

export async function updateProfileRole(userId: string, role: string) {
  await updateDoc(doc(db, "profiles", userId), { role: role });
}
