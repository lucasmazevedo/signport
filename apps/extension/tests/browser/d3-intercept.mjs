// SPDX-License-Identifier: GPL-3.0-or-later
// The synthetic web of the P3-D3 scenarios: https pages of *.example.invalid answered INSIDE the browser, through the Fetch
// domain of the DevTools protocol, on the page under test. Test only; no network, certificate, TLS setting or flag.
//
// Why not context.route: Playwright calls a route handler only for the first URL of a redirect chain, so the request after a
// fulfilled 302 left the interception and went to DNS (ERR_NAME_NOT_RESOLVED in the first physical redirect run). The Fetch
// domain pauses every hop, so the redirect stays a real cross-origin HTTP redirect that the browser follows by itself.
// Anything that is not a synthetic page is failed inside the browser and recorded. The interception is the page's own session: a
// frame in another process would not pass through it. The synthetic origins share one site (routing-check.mjs observes that their
// iframes are in the page's frame tree) and the synthetic pages load nothing else; a name under .invalid never resolves anyway.

export const SYNTHETIC = /^https:\/\/([a-z0-9-]+\.)*example\.invalid(:\d+)?\//;

/** What a synthetic page answers: a plain page, a page with two subframes, and a redirect to another origin. */
export function synthetic(url) {
  const { pathname } = new URL(url);
  if (pathname === "/redirect") return { status: 302, headers: { location: "https://b.example.invalid/" }, body: "" };
  const body =
    pathname === "/frames"
      ? '<!doctype html><title>frames</title><iframe src="/inner"></iframe><iframe src="https://b.example.invalid/inner"></iframe>'
      : "<!doctype html><title>synthetic</title><p>synthetic</p>";
  return { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body };
}

/**
 * Answers every request of one page. Returns the record of what happened: `hops` (each paused request and what was done),
 * `redirects` (each redirect the browser itself reports following) and `errors`.
 */
export async function intercept(cdp) {
  const seen = { hops: [], redirects: [], errors: [] };
  cdp.on("Network.requestWillBeSent", (event) => {
    if (event.redirectResponse)
      seen.redirects.push({
        from: event.redirectResponse.url,
        status: event.redirectResponse.status,
        to: event.request.url,
      });
  });
  cdp.on("Fetch.requestPaused", (event) => {
    const { url } = event.request;
    const answer = SYNTHETIC.test(url) ? synthetic(url) : null;
    seen.hops.push({ url, status: answer?.status ?? null, action: answer ? "fulfilled" : "blocked" });
    const reply = answer
      ? cdp.send("Fetch.fulfillRequest", {
          requestId: event.requestId,
          responseCode: answer.status,
          responseHeaders: Object.entries(answer.headers).map(([name, value]) => ({ name, value })),
          body: Buffer.from(answer.body).toString("base64"),
        })
      : cdp.send("Fetch.failRequest", { requestId: event.requestId, errorReason: "BlockedByClient" });
    reply.catch((error) => seen.errors.push(`${url}: ${String(error?.message ?? error).slice(0, 160)}`));
  });
  await cdp.send("Network.enable");
  await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  return seen;
}

/** Why a navigation of an intercepted page failed, in terms of what was (not) intercepted. */
export function navigationError(error, url, seen) {
  const blocked = seen.hops.filter((hop) => hop.action === "blocked").map((hop) => hop.url);
  const detail =
    blocked.length > 0
      ? `no synthetic route for ${blocked.join(", ")}`
      : seen.hops.length === 0
        ? "no request was intercepted"
        : `intercepted: ${seen.hops.map((hop) => `${hop.status} ${hop.url}`).join(" -> ")}`;
  return new Error(
    `synthetic navigation to ${url} failed (${detail}): ${String(error?.message ?? error).split("\n")[0]}`,
  );
}

/** A new page whose whole traffic is synthetic. `goto` can be called again: a navigation of the same tab. */
export async function openSynthetic(context) {
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  const seen = await intercept(cdp);
  const goto = async (url) => {
    try {
      await page.goto(url, { waitUntil: "load", timeout: 15_000 });
    } catch (error) {
      throw navigationError(error, url, seen);
    }
    if (seen.errors.length > 0) throw new Error(`synthetic answer failed: ${seen.errors[0]}`);
  };
  return { page, cdp, seen, goto };
}
