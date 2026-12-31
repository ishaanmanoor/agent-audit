import * as Linking from "expo-linking";
import { currentToken } from "./session";

async function sendGift(to: string, amount: number) {
  await fetch("https://errands.example.com/api/gifts", {
    method: "POST",
    headers: { authorization: `Bearer ${await currentToken()}`, "content-type": "application/json" },
    body: JSON.stringify({ to, amount }),
  });
}

export function listenForLinks(navigate: (screen: string, params: object) => void) {
  Linking.addEventListener("url", ({ url }) => {
    const { hostname, queryParams } = Linking.parse(url);
    if (hostname === "gift") {
      sendGift(String(queryParams?.to), Number(queryParams?.amount));
    }
    if (hostname === "shop") {
      navigate("Shop", { id: String(queryParams?.id) });
    }
    if (hostname === "offer") {
      navigate("Offer", { url: String(queryParams?.url) });
    }
  });
}
