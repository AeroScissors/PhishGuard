import { describe, expect, it } from "vitest";
import { cleanDeviceName, defaultDeviceName, handoffError, isLocalConsole, localServer, newPairingState, pairingUrl, type PendingPairing } from "../../src/shared/pairing";

const NOW = 1_000_000;
const pending: PendingPairing = { serverUrl: "https://localhost", origin: "https://localhost", state: "a".repeat(32), tabId: 7, expiresAt: NOW + 60_000 };
const sender = { tab: { id: 7 }, frameId: 0, url: "https://localhost/connect#state=x" };
const msg = { state: "a".repeat(32), code: "ABCD-1234" };

describe("handoffError", () => {
  it("accepts the right tab, frame, origin, state and a sensible code", () => {
    expect(handoffError(pending, sender, msg, NOW)).toBeNull();
  });
  it("refuses when no pairing is pending", () => {
    expect(handoffError(null, sender, msg, NOW)).not.toBeNull();
    expect(handoffError(undefined, sender, msg, NOW)).not.toBeNull();
  });
  it("refuses a different tab", () => {
    expect(handoffError(pending, { ...sender, tab: { id: 8 } }, msg, NOW)).not.toBeNull();
    expect(handoffError(pending, { ...sender, tab: undefined }, msg, NOW)).not.toBeNull();
  });
  it("refuses a sub-frame", () => {
    expect(handoffError(pending, { ...sender, frameId: 3 }, msg, NOW)).not.toBeNull();
  });
  it("refuses another origin, including look-alikes and an unparsable url", () => {
    expect(handoffError(pending, { ...sender, url: "https://evil.test/connect" }, msg, NOW)).not.toBeNull();
    expect(handoffError(pending, { ...sender, url: "https://localhost.evil.test/" }, msg, NOW)).not.toBeNull();
    expect(handoffError(pending, { ...sender, url: "http://localhost/connect" }, msg, NOW)).not.toBeNull();
    expect(handoffError(pending, { ...sender, url: "not a url" }, msg, NOW)).not.toBeNull();
  });
  it("refuses a wrong or non-string state", () => {
    expect(handoffError(pending, sender, { ...msg, state: "b".repeat(32) }, NOW)).not.toBeNull();
    expect(handoffError(pending, sender, { ...msg, state: 5 }, NOW)).not.toBeNull();
  });
  it("refuses an expired pairing", () => {
    expect(handoffError(pending, sender, msg, pending.expiresAt)).not.toBeNull();
    expect(handoffError(pending, sender, msg, pending.expiresAt + 1)).not.toBeNull();
  });
  it("refuses empty, oversized or non-string codes", () => {
    expect(handoffError(pending, sender, { ...msg, code: "" }, NOW)).not.toBeNull();
    expect(handoffError(pending, sender, { ...msg, code: "x".repeat(65) }, NOW)).not.toBeNull();
    expect(handoffError(pending, sender, { ...msg, code: 123 }, NOW)).not.toBeNull();
    expect(handoffError(pending, sender, { ...msg, code: "x".repeat(64) }, NOW)).toBeNull();
  });
});

describe("pairing helpers", () => {
  it("offers automatic enrolment only to the local HTTPS console's top frame", () => {
    const server = "https://localhost";
    expect(isLocalConsole(sender, server)).toBe(true);
    expect(isLocalConsole({ ...sender, frameId: 1 }, server)).toBe(false);
    expect(isLocalConsole({ ...sender, tab: {} }, server)).toBe(false);
    expect(isLocalConsole(sender, null)).toBe(false);
    for (const url of ["http://localhost/", "https://localhost:8443/", "https://localhost.example.test/"]) {
      expect(isLocalConsole({ ...sender, url }, server)).toBe(false);
    }
  });
  it("accepts the console on the port PhishGuard Setup chose, and no other port", () => {
    const server = localServer("https://localhost:24652");
    expect(server).toBe("https://localhost:24652");
    expect(isLocalConsole({ ...sender, url: "https://localhost:24652/start" }, server)).toBe(true);
    for (const url of ["https://localhost/", "https://localhost:24653/", "http://localhost:24652/"]) {
      expect(isLocalConsole({ ...sender, url }, server)).toBe(false);
    }
  });
  it("treats only a plain HTTPS localhost address as local", () => {
    expect(localServer("https://localhost")).toBe("https://localhost");
    for (const url of ["", "http://localhost:8099", "https://phishguard.example.com", "https://localhost.example.test", "https://localhost:24652/other"]) {
      expect(localServer(url)).toBeNull();
    }
  });

  it("makes 32 lowercase hex characters from 16 bytes", () => {
    const s = newPairingState((b) => b.fill(0xab));
    expect(s).toBe("ab".repeat(16));
    expect(newPairingState()).toMatch(/^[0-9a-f]{32}$/);
  });
  it("names the device after the OS", () => {
    expect(defaultDeviceName("win")).toBe("Chrome on Windows");
    expect(defaultDeviceName("mac")).toBe("Chrome on macOS");
    expect(defaultDeviceName("linux")).toBe("Chrome on Linux");
    expect(defaultDeviceName("cros")).toBe("Chrome on ChromeOS");
    expect(defaultDeviceName("openbsd")).toBe("Chrome on openbsd");
  });
  it("builds the connect url with an encoded name", () => {
    expect(pairingUrl("https://localhost", "abc", "Chrome on Windows")).toBe("https://localhost/connect#state=abc&name=Chrome%20on%20Windows");
  });
  it("keeps a 1-120 character suggested name, else the default", () => {
    expect(cleanDeviceName("  Priya's laptop ", "d")).toBe("Priya's laptop");
    expect(cleanDeviceName("   ", "d")).toBe("d");
    expect(cleanDeviceName("x".repeat(121), "d")).toBe("d");
    expect(cleanDeviceName(5, "d")).toBe("d");
  });
});
