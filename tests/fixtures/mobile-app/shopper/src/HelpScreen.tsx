import React from "react";
import { WebView } from "react-native-webview";

export function HelpScreen({ onClose }: { onClose: () => void }) {
  return <WebView source={{ uri: "https://help.errands.example.com/app" }} onMessage={onClose} />;
}
