import { describe, it, expect, vi, afterEach } from "vitest";
import { api } from "./api";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("api client contracts", () => {
  it("sends false-positive reports as query parameters matching backend contract", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: "fp-1", reviewed: false }), { status: 201 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await api.analytics.fpReport(
      {
        scan_id: "scan-123",
        reason: "Legitimate invoice",
        original_score: 78,
        original_verdict: "CRITICAL",
      },
      "jwt-token-1",
    );

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toContain("/analytics/false-positives?");
    expect(url).toContain("scan_id=scan-123");
    expect(url).toContain("reason=Legitimate+invoice");
    expect(url).toContain("original_score=78");
    expect(url).toContain("original_verdict=CRITICAL");
    expect(init.method).toBe("POST");
    expect(init.headers["Authorization"]).toBe("Bearer jwt-token-1");
  });

  it("calls PATCH false-positive review endpoint with encoded resolution", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: "fp-99", reviewed: true }), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await api.analytics.fpReview("fp-99", "Confirmed safe sender", "jwt-token-2");

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toContain("/analytics/false-positives/fp-99/review?resolution=Confirmed+safe+sender");
    expect(init.method).toBe("PATCH");
    expect(init.headers["Authorization"]).toBe("Bearer jwt-token-2");
  });

  it("does not override Content-Type with application/json for FormData EML uploads", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ sender: "a@b.com", auth_results: {} }), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const file = new File(["Subject: Test\n\nHello"], "test.eml", { type: "message/rfc822" });
    await api.email.scanEml(file, "jwt-token-3");

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toContain("/email/scan-eml");
    expect(init.method).toBe("POST");
    expect(init.body).toBeInstanceOf(FormData);
    expect(init.headers["Content-Type"]).toBeUndefined();
    expect(init.headers["Authorization"]).toBe("Bearer jwt-token-3");
  });
});
