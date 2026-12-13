import { doc, updateDoc } from "firebase/firestore";
import { db } from "./firebase";

export async function updateDisplayName(userId: string, displayName: string) {
  await updateDoc(doc(db, "profiles", userId), { displayName: displayName.trim() });
}
