import { afterEach, describe, expect, it, vi } from "vitest";
import { NetworkError, api } from "../../src/shared/api";

const opts = { serverUrl: "https://localhost", apiKey: "k", timeoutMs: 1000 };
const slow = () => Promise.reject(new DOMException("slow", "TimeoutError"));
const answer = () => Promise.resolve(new Response(JSON.stringify({ action: "allow" }), { status: 200 }));

afterEach(() => vi.unstubAllGlobals());

describe("api.check", () => {
  it("asks once more after one slow answer, so a normal website still opens", async () => {
    const fetch = vi.fn().mockImplementationOnce(slow).mockImplementationOnce(answer);
    vi.stubGlobal("fetch", fetch);
    await expect(api.check(opts, "https://x.test/", "click")).resolves.toEqual({ action: "allow" });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("gives up after a second slow answer", async () => {
    const fetch = vi.fn().mockImplementation(slow);
    vi.stubGlobal("fetch", fetch);
    await expect(api.check(opts, "https://x.test/", "click")).rejects.toThrow("did not answer in time");
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("does not repeat a check when the server is down", async () => {
    const fetch = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    vi.stubGlobal("fetch", fetch);
    await expect(api.check(opts, "https://x.test/", "click")).rejects.toBeInstanceOf(NetworkError);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
