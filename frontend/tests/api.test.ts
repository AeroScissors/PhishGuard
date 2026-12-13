import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, get, post } from "../src/lib/api";
import { mockApi } from "./helpers";

afterEach(() => { vi.unstubAllGlobals(); document.cookie = "pg_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT"; });

describe("api client", () => {
  it("sends the CSRF token on changes but not on reads", async () => {
    document.cookie = "pg_csrf=tok%2B123";
    const calls = mockApi([{ path: "/api/v1/x", body: {} }, { method: "POST", path: "/api/v1/x", body: {} }]);
    await get("/api/v1/x");
    await post("/api/v1/x", { a: 1 });
    expect(calls[0]!.headers["X-CSRF-Token"]).toBeUndefined();
    expect(calls[1]!.headers["X-CSRF-Token"]).toBe("tok+123");
    expect(calls[1]!.body).toEqual({ a: 1 });
  });

  it("surfaces the server's error message and field errors", async () => {
    mockApi([{ method: "POST", path: "/api/v1/blocklist", status: 422, body: { error: { code: "validation_error", message: "The request is invalid.", details: { errors: [{ loc: ["body", "reason"], msg: "too short" }] } } } }]);
    const err = await post("/api/v1/blocklist", {}).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.message).toBe("The request is invalid. reason: too short");
  });

  it("reports an unreachable server plainly", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed"); }));
    const err = await get("/api/v1/x").catch((e) => e);
    expect(err.code).toBe("network");
    expect(err.message).toMatch(/could not be reached/);
  });
});
