import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import { mountHelpSearch } from "./widgets/help-search.js";
import { showWelcome } from "./widgets/welcome.js";
import { startEmbedBridge } from "./embed/bridge.js";
import { listenForCheckout } from "./embed/checkout-frame.js";
import { listenForPartnerTheme } from "./embed/partner.js";

createRoot(document.getElementById("root")).render(<App />);
mountHelpSearch(document.getElementById("help-results"));
showWelcome(document.getElementById("welcome"));
startEmbedBridge();
listenForCheckout();
listenForPartnerTheme();
