import React, { useRef } from "react";
import { WebView } from "react-native-webview";
import { currentToken } from "./session";

export function OfferScreen({ route }: { route: { params: { url: string } } }) {
  const view = useRef<WebView>(null);
  async function reply() {
    view.current?.postMessage(JSON.stringify({ token: await currentToken() }));
  }
  return <WebView ref={view} source={{ uri: route.params.url }} onMessage={reply} />;
}
