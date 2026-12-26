import { type BridgeWindow, offerPasskeyToken, startPasskeyBridge } from "./passkey-bridge.ts";

if (window.isSecureContext) offerPasskeyToken(window, startPasskeyBridge(window as unknown as BridgeWindow).token);
