import AsyncStorage from "@react-native-async-storage/async-storage";
import * as SecureStore from "expo-secure-store";

export async function saveSession(token: string) {
  await AsyncStorage.setItem("session_token", token);
}

export async function saveRefresh(token: string) {
  await SecureStore.setItemAsync("refresh_token", token);
}

export async function saveTheme(name: string) {
  await AsyncStorage.setItem("design_tokens", name);
}

export async function currentToken() {
  return AsyncStorage.getItem("session_token");
}
