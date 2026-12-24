"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const express = require("express");
const registerAuditRoutes = require("../src/routes/audit");

test("audit logs and export refuse days that do not exist", async (t) => {
  let filtered = 0;
  const pass = (_req, _res, next) => next();
  const app = express();
  registerAuditRoutes(app, {
    authenticate: pass,
    requireAuditAccess: pass,
    getFilteredAuditLogs: () => { filtered += 1; return []; },
    convertAuditLogsToCSV: () => "",
    auditLog() {},
    getAuditActor: () => ({}),
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const endpoints = [["GET", "/audit/logs"], ["POST", "/audit/export"]];
  const call = async (method, path, query) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}?${query}`, { method });
    await res.arrayBuffer();
    return res.status;
  };

  const impossible = ["2026-02-30", "2026-02-29", "2100-02-29", "2026-04-31", "2026-13-01", "Feb 30 2026", "not-a-date"];
  for (const [method, path] of endpoints) {
    for (const name of ["startDate", "endDate"]) {
      for (const day of impossible) assert.equal(await call(method, path, `${name}=${encodeURIComponent(day)}`), 400, `${method} ${name}=${day}`);
      assert.equal(await call(method, path, `${name}=2026-01-01&${name}=2026-01-02`), 400, `${method} repeated ${name}`);
    }
    assert.equal(await call(method, path, "startDate=2026-02-30T10:00:00Z"), 400, `${method} impossible timestamp`);
  }
  assert.equal(filtered, 0);
  for (const [method, path] of endpoints) {
    for (const query of ["startDate=2028-02-29&endDate=2028-02-29", "startDate=2000-02-29", "endDate=2026-02-28", "startDate=2026-02-28T10:00:00Z"]) {
      assert.equal(await call(method, path, query), 200, `${method} ${query}`);
    }
  }
});
