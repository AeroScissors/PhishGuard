/// <reference types="node" />
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("extension ID", () => {
  it("is the one PhishGuard Setup writes Chrome policy for", () => {
    const manifest = JSON.parse(readFileSync(new URL("../../static/manifest.json", import.meta.url), "utf8"));
    // Chrome's rule: the first 32 hex digits of SHA-256(public key), written with the letters a-p.
    const hex = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex").slice(0, 32);
    const id = [...hex].map((h) => String.fromCharCode(97 + parseInt(h, 16))).join("");
    const installer = readFileSync(new URL("../../../installer/phishguard.ps1", import.meta.url), "utf8");
    expect(installer).toContain(`$ExtensionId = '${id}'`);
  });
});
