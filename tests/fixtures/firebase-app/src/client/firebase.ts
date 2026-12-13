import { initializeApp } from "firebase/app";
import { getFirestore } from "firebase/firestore";

const app = initializeApp({ projectId: "cedar-example-project" });
export const db = getFirestore(app);
