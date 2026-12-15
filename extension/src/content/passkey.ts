import { type BridgeWindow, offerPasskeyToken, startPasskeyBridge } from "./passkey-bridge.ts";

offerPasskeyToken(window, startPasskeyBridge(window as unknown as BridgeWindow).token);
