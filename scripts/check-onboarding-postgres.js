const assert = require("node:assert/strict");
const { Client } = require("pg");

const connectionString = process.env.DATABASE_URL;
assert.ok(connectionString, "DATABASE_URL must point to the temporary GitHub Actions PostgreSQL service");

const claimSql = `
  UPDATE onboarding_stalled_claim_test
  SET status='needs_admin',
      last_error='Package delivery stalled; manual review required to avoid duplicate messages',
      updated_at=NOW()
  WHERE conversation_id=$1 AND status='started'
    AND updated_at < NOW() - INTERVAL '10 minutes'
  RETURNING conversation_id
`;

async function main() {
  const first = new Client({ connectionString });
  const second = new Client({ connectionString });
  await Promise.all([first.connect(), second.connect()]);
  try {
    await first.query(`
      CREATE TABLE IF NOT EXISTS onboarding_stalled_claim_test (
        conversation_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        last_error TEXT NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await first.query("TRUNCATE onboarding_stalled_claim_test");
    await first.query(
      "INSERT INTO onboarding_stalled_claim_test (conversation_id,status,updated_at) VALUES ($1,'started',NOW() - INTERVAL '11 minutes')",
      ["stale-concurrent"]
    );

    const results = await Promise.all([
      first.query(claimSql, ["stale-concurrent"]),
      second.query(claimSql, ["stale-concurrent"])
    ]);
    const winners = results.filter(result => result.rowCount === 1).length;
    const losers = results.filter(result => result.rowCount === 0).length;
    assert.equal(winners, 1, "Exactly one concurrent worker must claim a stale delivery");
    assert.equal(losers, 1, "The competing worker must lose without a duplicate claim");

    const staleRow = await first.query(
      "SELECT status,last_error FROM onboarding_stalled_claim_test WHERE conversation_id=$1",
      ["stale-concurrent"]
    );
    assert.equal(staleRow.rows[0].status, "needs_admin");
    assert.match(staleRow.rows[0].last_error, /manual review required/);

    await first.query(
      "INSERT INTO onboarding_stalled_claim_test (conversation_id,status,updated_at) VALUES ($1,'started',NOW())",
      ["fresh-row"]
    );
    const fresh = await second.query(claimSql, ["fresh-row"]);
    assert.equal(fresh.rowCount, 0, "A fresh started delivery must not be claimed as stalled");
    const freshRow = await first.query(
      "SELECT status FROM onboarding_stalled_claim_test WHERE conversation_id=$1",
      ["fresh-row"]
    );
    assert.equal(freshRow.rows[0].status, "started");

    console.log("Real PostgreSQL onboarding lease test passed: one concurrent winner, one loser, fresh row untouched.");
  } finally {
    await first.query("DROP TABLE IF EXISTS onboarding_stalled_claim_test").catch(() => {});
    await Promise.all([first.end(), second.end()]);
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
