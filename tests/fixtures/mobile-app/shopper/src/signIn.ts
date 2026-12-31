import { makeRedirectUri, useAuthRequest } from "expo-auth-session";

const discovery = {
  authorizationEndpoint: "https://id.example.com/authorize",
  tokenEndpoint: "https://id.example.com/token",
};

export function useShopperSignIn() {
  return useAuthRequest(
    { clientId: "shopper", scopes: ["openid"], redirectUri: makeRedirectUri({ scheme: "shopper" }), usePKCE: false },
    discovery,
  );
}

export function useWalletSignIn() {
  return useAuthRequest(
    { clientId: "wallet", scopes: ["openid", "wallet"], redirectUri: makeRedirectUri({ scheme: "shopper" }) },
    discovery,
  );
}
