import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { runWatchDawg } from "../../watchdawg.js";
import { createIdentityHandler } from "./identity-http.mjs";
import { openPersistentService } from "./persistent-service.mjs";

const adapters = Object.freeze({
  "watch-dawg": {
    audit: { effect: "read", run: (input) => runWatchDawg(input) }
  }
});

export function createUnifiedServer({ origin, path, basePath, now, sessionMs, configureAdapters }) {
  const service = openPersistentService({ path, now, sessionMs, adapters, configureAdapters });
  try {
    const handler = createIdentityHandler({ origin, basePath, service });
    const server = createServer({
      requestTimeout: 15_000, headersTimeout: 10_000, connectionsCheckingInterval: 1000,
      keepAliveTimeout: 5000, maxHeaderSize: 8192
    }, handler);
    server.maxConnections = 128;
    server.once("close", () => service.close());
    return { server, service };
  } catch (error) {
    service.close();
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 3100);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid PORT");
  const { server } = createUnifiedServer({
    origin: process.env.TRUST_PUBLIC_ORIGIN,
    path: process.env.TRUST_IDENTITY_DB,
    basePath: process.env.TRUST_API_PATH
  });
  server.listen(port, "127.0.0.1", () => process.stdout.write("Unified API listening on loopback\n"));
  process.once("SIGTERM", () => server.close());
  process.once("SIGINT", () => server.close());
}
