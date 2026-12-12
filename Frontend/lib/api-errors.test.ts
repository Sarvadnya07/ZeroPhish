import { describe, it, expect, vi, afterEach } from "vitest";
import { api, ApiError } from "./api";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function stubFetch(response: Response) {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
}

describe("api error handling", () => {
  it("throws ApiError carrying the HTTP status and backend detail string", async () => {
    stubFetch(new Response(JSON.stringify({ detail: "Not authenticated" }), { status: 401 }));
    const err = await api.incidents.list("t").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toBeInstanceOf(Error); // existing callers rely on Error.message
    expect(err.status).toBe(401);
    expect(err.message).toBe("Not authenticated");
    expect(err.isAuthError).toBe(true);
  });

  it("treats 403 as an auth error but 500 as not", async () => {
    stubFetch(new Response(JSON.stringify({ detail: "Forbidden" }), { status: 403 }));
    expect(((await api.admin.users("t").catch((e) => e)) as ApiError).isAuthError).toBe(true);

    stubFetch(new Response("boom", { status: 500, statusText: "Internal Server Error" }));
    const err = (await api.admin.users("t").catch((e) => e)) as ApiError;
    expect(err.status).toBe(500);
    expect(err.isAuthError).toBe(false);
    // Non-JSON error bodies must fall back to a safe message, never raw server text
    expect(err.message).toBe("Internal Server Error");
  });

  it("surfaces the first message from FastAPI 422 validation errors", async () => {
    stubFetch(
      new Response(JSON.stringify({ detail: [{ loc: ["body", "url"], msg: "Invalid URL" }] }), { status: 422 }),
    );
    const err = (await api.webhooks.create({}, "t").catch((e) => e)) as ApiError;
    expect(err.status).toBe(422);
    expect(err.message).toBe("Invalid URL");
  });

  it("falls back to a generic message when detail is missing", async () => {
    stubFetch(new Response(JSON.stringify({}), { status: 400, statusText: "" }));
    const err = (await api.incidents.get("x", "t").catch((e) => e)) as ApiError;
    expect(err.message).toBe("HTTP 400");
  });

  it("raises ApiError (not a raw SyntaxError) when a 200 response is not valid JSON", async () => {
    stubFetch(new Response("<html>gateway error</html>", { status: 200 }));
    const err = await api.incidents.list("t").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe("The server returned an unreadable response");
  });

  it("returns undefined for 204 responses", async () => {
    stubFetch(new Response(null, { status: 204 }));
    await expect(api.webhooks.delete("id", "t")).resolves.toBeUndefined();
  });
});
