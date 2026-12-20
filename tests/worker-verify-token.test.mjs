import { readFile } from "node:fs/promises";
import vm from "node:vm";
import assert from "node:assert/strict";

const source = (await readFile(new URL("../worker.js", import.meta.url), "utf8"))
  .replace("export default {", "globalThis.worker = {");
const context = vm.createContext({ URL, URLSearchParams, Request, Response });
vm.runInContext(source, context);
const worker = context.worker;

async function verify({ mode = "subscribe", token, configured = "secret", challenge = "12345" }) {
  const url = new URL("https://example.test/");
  url.searchParams.set("hub.mode", mode);
  if (token !== undefined) url.searchParams.set("hub.verify_token", token);
  url.searchParams.set("hub.challenge", challenge);
  const response = await worker.fetch(new Request(url), { VERIFY_TOKEN: configured });
  return { status: response.status, body: await response.text() };
}

const cases = [
  ["matching token", { token: "secret" }, 200, "12345"],
  ["incoming whitespace trimmed", { token: "  secret  " }, 200, "12345"],
  ["configured whitespace trimmed", { token: "secret", configured: " secret " }, 200, "12345"],
  ["mismatch rejected", { token: "wrong" }, 403, "Forbidden"],
  ["empty incoming rejected", { token: "" }, 403, "Forbidden"],
  ["empty configured rejected", { token: "secret", configured: "" }, 403, "Forbidden"],
  ["wrong mode rejected", { mode: "unsubscribe", token: "secret" }, 403, "Forbidden"],
];

for (const [name, input, status, body] of cases) {
  const actual = await verify(input);
  assert.equal(actual.status, status, name);
  assert.equal(actual.body, body, name);
  console.log("PASS", name);
}
console.log(`Passed ${cases.length}/${cases.length} verification tests.`);
