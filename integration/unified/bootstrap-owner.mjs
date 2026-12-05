import { openIdentityStore } from "./identity-store.mjs";

const [, , name] = process.argv;
if (!name || process.argv.length !== 3 || process.stdin.isTTY) {
  throw new Error("Usage: provide the account name as the sole argument and the password on stdin");
}

const chunks = [];
let bytes = 0;
for await (const chunk of process.stdin) {
  bytes += chunk.length;
  if (bytes > 1025) throw new Error("Invalid password");
  chunks.push(chunk);
}
const password = Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
const store = openIdentityStore({ path: process.env.TRUST_IDENTITY_DB });
try {
  const recovery = await store.bootstrap(name, password);
  process.stdout.write(`Save this one-time recovery code in the owner password manager: ${recovery}\n`);
} finally {
  store.close();
}
