const { getDb } = require("../db");
const { jsonStringify, nowIso, parseRowObject, runWrite } = require("./repositoryUtils");

function loadAccountShares({ strict = false } = {}) {
  const rows = getDb().prepare("SELECT owner_username, share_json FROM account_shares").all();
  return Object.fromEntries(rows.map((row) => [
    row.owner_username,
    parseRowObject(row.share_json, { strict }),
  ]));
}

function saveAccountShares(shares = {}) {
  const db = getDb();
  const now = nowIso();
  runWrite(db, () => {
    db.prepare("DELETE FROM account_shares").run();
    const insert = db.prepare(`
      INSERT INTO account_shares (owner_username, share_json, updated_at)
      VALUES (?, ?, ?)
    `);
    for (const [owner, share] of Object.entries(shares || {})) {
      if (!owner.trim()) continue;
      insert.run(owner, jsonStringify(share), share?.updatedAt || now);
    }
  });
}

module.exports = { loadAccountShares, saveAccountShares };
