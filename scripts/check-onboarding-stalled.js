const fs = require("node:fs");
const assert = require("node:assert/strict");

const app = fs.readFileSync("app.js", "utf8");
const start = app.indexOf("async function trySendOnboardingPackage(");
const end = app.indexOf("\nasync function sendMessengerAutoReply(", start);
assert.ok(start >= 0 && end > start, "Could not locate onboarding package helper");
const source = app.slice(start, end);

function makeHarness({ stale, updateWins = stale }) {
  const calls = { handoffs: [], messenger: [], saved: [], fetch: [], updates: [] };
  const pool = {
    async query(sql, params) {
      if (sql.includes("SELECT status, updated_at")) {
        return { rowCount: 1, rows: [{ status: "started", updated_at: stale ? "old" : "recent" }] };
      }
      if (sql.includes("UPDATE onboarding_package_deliveries") && sql.includes("SET status='needs_admin'")) {
        calls.updates.push({ sql, params });
        return { rowCount: updateWins ? 1 : 0, rows: updateWins ? [{ conversation_id: params[0] }] : [] };
      }
      throw new Error("Unexpected database query in stalled-delivery test: " + sql);
    }
  };
  const deps = {
    pool,
    isClearRegistrationIntent: () => true,
    setAdminHandoff: async (...args) => calls.handoffs.push(args),
    neutralHoldingReply: () => "Admin စစ်ဆေးပေးနေပါသည်။",
    sendMessengerText: async (id, text) => {
      calls.messenger.push({ id, text });
      return { message_id: "mock-message-1" };
    },
    saveMessage: async message => { calls.saved.push(message); },
    TELEGRAM_BOT_TOKEN: "mock-token",
    fetch: async (url, options) => {
      calls.fetch.push({ url, options });
      return { ok: true, json: async () => ({ ok: true, result: { message_id: 88 } }) };
    },
    console: { log() {}, error() {} },
    AbortSignal
  };
  const fn = new Function(...Object.keys(deps), source + "\nreturn trySendOnboardingPackage;");
  return { run: fn(...Object.values(deps)), calls };
}

async function testStaleMessenger() {
  const h = makeHarness({ stale: true });
  const handled = await h.run("messenger", "customer-1", "အကောင့်ဖွင့်ချင်ပါတယ်", "Test Customer");
  assert.equal(handled, true);
  assert.equal(h.calls.updates.length, 1);
  const sql = h.calls.updates[0].sql;
  assert.match(sql, /status='started'/);
  assert.match(sql, /updated_at < NOW\(\) - INTERVAL '10 minutes'/);
  assert.match(sql, /RETURNING conversation_id/);
  assert.equal(h.calls.handoffs.length, 1, "Admin Handoff must activate exactly once");
  assert.deepEqual(h.calls.handoffs[0].slice(0, 2), ["customer-1", true]);
  assert.equal(h.calls.messenger.length, 1, "Only the holding reply should be sent; package must not replay");
  assert.equal(h.calls.saved.length, 1, "Only the holding reply should be saved");
  assert.equal(h.calls.saved[0].text, "Admin စစ်ဆေးပေးနေပါသည်။");
  assert.equal(h.calls.saved[0].direction, "outgoing");
}

async function testStaleTelegram() {
  const h = makeHarness({ stale: true });
  await h.run("telegram", "customer-2", "အကောင့်ဖွင့်ချင်ပါတယ်", "Test Customer");
  assert.equal(h.calls.handoffs.length, 1);
  assert.equal(h.calls.fetch.length, 1, "Only one Telegram holding reply; no package links or images replay");
  assert.match(h.calls.fetch[0].url, /sendMessage$/);
  assert.equal(h.calls.saved.length, 1);
  assert.equal(h.calls.saved[0].platform, "telegram");
}

async function testFreshStartedIsUntouched() {
  const h = makeHarness({ stale: false });
  await h.run("messenger", "customer-3", "အကောင့်ဖွင့်ချင်ပါတယ်", "Test Customer");
  assert.equal(h.calls.updates.length, 1, "Fresh started row should be checked atomically");
  assert.equal(h.calls.handoffs.length, 0, "Fresh delivery must not be handed off");
  assert.equal(h.calls.messenger.length, 0, "Fresh delivery must not send a holding reply");
  assert.equal(h.calls.saved.length, 0);
}

async function testConcurrentWorkerAlreadyClaimedStaleRow() {
  const h = makeHarness({ stale: true, updateWins: false });
  await h.run("messenger", "customer-4", "အကောင့်ဖွင့်ချင်ပါတယ်", "Test Customer");
  assert.equal(h.calls.updates.length, 1);
  assert.equal(h.calls.handoffs.length, 0, "A worker that loses the atomic update must not change handoff state");
  assert.equal(h.calls.messenger.length, 0, "A worker that loses the atomic update must not send a duplicate holding reply");
  assert.equal(h.calls.fetch.length, 0);
  assert.equal(h.calls.saved.length, 0);
}

(async () => {
  await testStaleMessenger();
  await testStaleTelegram();
  await testFreshStartedIsUntouched();
  await testConcurrentWorkerAlreadyClaimedStaleRow();
  console.log("MRM stalled onboarding mock tests passed (Messenger, Telegram, fresh lease, concurrent claim).");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
