import { renderReceiptHistory } from "./receipt-view.mjs";

// Mount behind HTTPS with the proxy configured to preserve the canonical Host.
const cookieName = "__Host-trust_worthy_session";
const cookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Strict";
const errorStatuses = new Map([
  ["Invalid credentials", 401], ["Invalid recovery", 401], ["Unauthorized", 401],
  ["Denied", 403], ["Rate limited", 429], ["Invalid account name", 400],
  ["Invalid receipt cursor", 400], ["Invalid password", 400], ["Invalid grant", 400], ["Invalid account change", 400],
  ["Account unavailable", 409], ["Session capacity", 429], ["Unavailable", 503],
  ["Writes disabled in prototype", 403]
]);

function readSession(request) {
  const entries = (request.headers.cookie ?? "").split(/;\s*/);
  const matches = entries.filter((entry) => entry.startsWith(cookieName + "="));
  return matches.length === 1 ? matches[0].slice(cookieName.length + 1) : undefined;
}

async function readJson(request) {
  const contentType = request.headers["content-type"]?.split(";")[0].trim();
  if (contentType !== "application/json") throw new HttpError(415, "Expected application/json");
  const chunks = [];
  let size = 0;
  // Keep the stream open for the error response if the size limit is exceeded.
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > 8192) throw new HttpError(413, "Request too large");
    chunks.push(chunk);
  }
  let input;
  try {
    input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "Invalid JSON");
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new HttpError(400, "Expected a JSON object");
  }
  return input;
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function createIdentityHandler({ origin, basePath = "/ai/api", service }) {
  const canonical = new URL(origin);
  if (canonical.protocol !== "https:" || canonical.origin !== origin) {
    throw new TypeError("Canonical HTTPS origin required");
  }
  if (!/^\/(?:[a-z0-9-]+\/)*[a-z0-9-]+$/.test(basePath)) throw new TypeError("Invalid API base path");

  const mutations = new Map([
    ["/register", async (_, input) => ({ recoveryCode: await service.register(input.name, input.password) })],
    ["/login", async (_, input, response) => {
      const session = await service.login(input.name, input.password);
      response.setHeader("Set-Cookie", `${cookieName}=${session}; ${cookieAttributes}`);
      return { ok: true };
    }],
    ["/logout", (session, _, response) => {
      service.logout(session);
      response.setHeader("Set-Cookie", `${cookieName}=; Max-Age=0; ${cookieAttributes}`);
      return { ok: true };
    }],
    ["/recover", async (_, input) => ({
      recoveryCode: await service.recover(input.name, input.recoveryCode, input.password)
    })],
    ["/dispatch", async (session, input) => ({ result: await service.dispatch(session, input) })],
    ["/admin/capability", (session, input) => {
      service.setCapability(session, input.name, input.capability, input.enabled);
      return { ok: true };
    }],
    ["/admin/disabled", (session, input) => {
      service.setDisabled(session, input.name, input.disabled);
      return { ok: true };
    }]
  ]);

  return async function handle(request, response) {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Content-Type", "application/json; charset=utf-8");
    response.setHeader("X-Content-Type-Options", "nosniff");
    try {
      if (request.headers.host !== canonical.host) throw new HttpError(421, "Unexpected host");
      if (!request.url?.startsWith(basePath + "/")) throw new HttpError(404, "Not found");
      const route = request.url.slice(basePath.length);
      const session = readSession(request);
      if (request.method === "GET" && route === "/session") {
        const principal = service.principal(session);
        if (!principal) throw new HttpError(401, "Unauthorized");
        response.end(JSON.stringify(principal));
        return;
      }
      const receiptRoute = route.split("?", 1)[0];
      if (request.method === "GET" && ["/receipts", "/receipts/view"].includes(receiptRoute)) {
        const query = new URLSearchParams(route.split("?").slice(1).join("?"));
        const before = query.get("before");
        if ([...query].length > 1 || (query.size && !before) ||
            (before && !/^[a-f0-9-]{36}$/.test(before))) {
          throw new HttpError(400, "Invalid receipt cursor");
        }
        const page = service.listReceipts(session, before);
        if (receiptRoute === "/receipts/view") {
          const html = renderReceiptHistory(page, basePath + receiptRoute);
          response.setHeader("Content-Type", "text/html; charset=utf-8");
          response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
          response.setHeader("Referrer-Policy", "no-referrer");
          response.end(html);
        } else {
          response.end(JSON.stringify(page));
        }
        return;
      }
      const mutate = mutations.get(route);
      if (!mutate) throw new HttpError(404, "Not found");
      if (request.method !== "POST") throw new HttpError(405, "Method not allowed");
      if (request.headers.origin !== origin) throw new HttpError(403, "Origin denied");
      const result = await mutate(session, await readJson(request), response);
      response.end(JSON.stringify(result));
    } catch (error) {
      const status = error instanceof HttpError ? error.status : errorStatuses.get(error?.message) ?? 500;
      response.statusCode = status;
      if (status === 413) response.setHeader("Connection", "close");
      response.end(JSON.stringify({ error: status === 500 ? "Internal error" : error.message }));
    }
  };
}
