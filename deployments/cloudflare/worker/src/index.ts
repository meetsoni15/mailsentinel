export interface Env {
  ORIGIN_URL: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const incomingUrl = new URL(request.url);

    // Block public access to Prometheus metrics at the Cloudflare edge
    if (incomingUrl.pathname === "/metrics" || incomingUrl.pathname.startsWith("/metrics/")) {
      return new Response("Forbidden", { status: 403 });
    }

    const targetUrl = new URL(incomingUrl.pathname + incomingUrl.search, env.ORIGIN_URL);
    const headers = new Headers(request.headers);
    const connectingIP = request.headers.get("CF-Connecting-IP");
    if (connectingIP) {
      headers.set("X-Forwarded-For", connectingIP);
      headers.set("X-Real-IP", connectingIP);
    }
    headers.set("X-Forwarded-Proto", "https");

    const originReq = new Request(targetUrl.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
    });

    const originResp = await fetch(originReq);
    const respHeaders = new Headers(originResp.headers);
    respHeaders.set("X-Content-Type-Options", "nosniff");
    respHeaders.set("X-Frame-Options", "DENY");
    respHeaders.set("Referrer-Policy", "strict-origin-when-cross-origin");

    return new Response(originResp.body, {
      status: originResp.status,
      statusText: originResp.statusText,
      headers: respHeaders,
    });
  },
};
