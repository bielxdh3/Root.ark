const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const test = require("node:test");
const { createOperation } = require("../sync-client/rootark-sync-protocol");
const { privateAuthorityDirectory } = require("./support/issue-65-private-authority-directory");

const ROOT = path.resolve(__dirname, "..");

function getUnusedPort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

function request(port, requestPath, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let text = "";
      res.on("data", (chunk) => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
    });
    req.once("error", reject);
    req.end(body);
  });
}

async function waitForServer(port, timeout = 90_000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    try { return await request(port, "/login.html"); }
    catch (error) {
      if (Date.now() > deadline) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

// The store only opens well-formed ciphertext records.
const syncRecord = createOperation({ operation: "create", objectId: "kept", deviceId: "device", keyEpoch: "epoch", compartmentId: "compartment",
  revision: { counter: 1, deviceId: "device" }, metadata: { path: "kept.txt" }, fileKey: crypto.randomBytes(32) });

// Every store that records an account name as the owner of something that
// outlives the account.
const RETAINED = {
  "folder ownership": ["folders.json", (name) => [
    { id: "root", name: "Root", isRoot: true, createdBy: "sistema" },
    { id: "kept", name: "Kept", createdBy: name },
  ]],
  "file ownership": ["file-permissions.json", (name) => ({ "root/private.txt": { public: false, owner: name, users: {} } })],
  "encrypted file key access": ["encrypted-files.json", (name) => ({ "root/secret.bin": { accessControl: { authorizedUsers: [name] } } })],
  "public link": ["public-links.json", (name) => ({ ["a".repeat(48)]: { folderId: "root", fileName: "private.txt", createdBy: name, expiresAt: "2999-01-01T00:00:00.000Z" } })],
  "pending upload": ["pending-uploads.json", (name) => ({ "root/waiting.txt": { folderId: "root", fileName: "waiting.txt", uploadedBy: name } })],
  "quarantined upload": ["quarantine.json", (name) => ({ items: [{ id: "held", uploader: name }] })],
  // Synced content is served by account name alone, so it is owned by whoever holds the name.
  "synced object": ["sync-objects.json", (name) => ({ version: 2, users: { [name]: { objects: { kept: syncRecord }, versions: {} } } })],
  "synced version history": ["sync-objects.json", (name) => ({ version: 2, users: { [name]: { objects: {}, versions: { kept: [syncRecord] } } } })],
};

async function startServer(t, fileName, build, dbEnabled, fallback = "true") {
  const password = crypto.randomBytes(24).toString("base64url");
  const cwd = privateAuthorityDirectory("rootark-issue-394-retained-owner-");
  let child;
  t.after(async () => {
    if (child && child.exitCode === null) {
      await new Promise((resolve) => { child.once("close", resolve); child.kill(); });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  const data = path.join(cwd, "data");
  fs.mkdirSync(data, { recursive: true });
  fs.symlinkSync(path.join(ROOT, "public"), path.join(cwd, "public"), "junction");
  const account = (username, role) => ({ username, password: bcrypt.hashSync(password, 10), role, permissions: {}, sessionVersion: 0 });
  fs.writeFileSync(path.join(data, "users.json"), JSON.stringify([
    { ...account("admin", "admin"), permissions: { manageUsers: true } },
  ]));
  fs.writeFileSync(path.join(data, fileName), JSON.stringify(build("agent")));

  const port = await getUnusedPort();
  child = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    cwd,
    env: {
      SystemRoot: process.env.SystemRoot,
      SystemDrive: process.env.SystemDrive,
      PATH: path.dirname(process.execPath),
      HOME: cwd, USERPROFILE: cwd, LOCALAPPDATA: cwd, TEMP: cwd, TMP: cwd,
      PORT: String(port),
      DB_ENABLED: dbEnabled,
      DATABASE_URL: path.join(data, "rootark.sqlite"),
      DB_READ_FALLBACK_JSON: fallback,
      DB_WRITE_LEGACY_JSON: dbEnabled === "true" ? "false" : "true",
      AUDIT_HMAC_KEY: crypto.randomBytes(48).toString("base64url"),
      ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    },
    stdio: "ignore",
    windowsHide: true,
  });
  await waitForServer(port);

  const loginBody = JSON.stringify({ username: "admin", password });
  const login = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(loginBody) },
    body: loginBody,
  });
  assert.equal(login.status, 200);
  const cookie = login.headers["set-cookie"].map((value) => value.split(";")[0]).join("; ");
  const csrf = decodeURIComponent(/rootark_csrf=([^;]+)/.exec(cookie)[1]);
  const headers = { cookie, origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf };
  const createUser = (username) => {
    const body = JSON.stringify({ username, password: crypto.randomBytes(24).toString("base64url"), role: "user" });
    return request(port, "/users", {
      method: "POST",
      headers: { ...headers, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      body,
    });
  };
  return { data, port, headers, createUser };
}

test("a username that still owns retained resources cannot be recreated", { timeout: 600_000 }, async (t) => {
  const cases = [
    ...Object.entries(RETAINED).map(([label, store]) => [label, store, "false"]),
    ["folder ownership with SQLite accounts", RETAINED["folder ownership"], "true"],
  ];
  for (const [label, [fileName, build], dbEnabled] of cases) {
    await t.test(label, { timeout: 120_000 }, async (subtest) => {
      const { data, port, headers, createUser } = await startServer(subtest, fileName, build, dbEnabled);

      // Resources seeded before the account exists do not block its first creation.
      assert.equal((await createUser("agent")).status, 201);
      assert.equal((await request(port, "/users/agent", { method: "DELETE", headers })).status, 200);
      const recreated = await createUser("agent");
      assert.equal(recreated.status, 409, `${label} must not pass to a new account: ${recreated.body}`);
      assert.match(JSON.parse(recreated.body).error, /recursos/i);
      // A name that was never deleted stays creatable, even with seeded ownership.
      fs.writeFileSync(path.join(data, "file-permissions.json"),
        JSON.stringify({ "root/seeded.txt": { public: false, owner: "newcomer", users: {} } }));
      assert.equal((await createUser("newcomer")).status, 201);
    });
  }
});

// An unreadable store is not an empty one: ownership is unknown, so the name stays refused.
async function assertRecreationUnconfirmed({ createUser }, label) {
  const response = await createUser("agent");
  assert.equal(response.status, 503, `${label} could not be read: ${response.status} ${response.body}`);
}

async function createAndDelete({ port, headers, createUser }) {
  assert.equal((await createUser("agent")).status, 201);
  assert.equal((await request(port, "/users/agent", { method: "DELETE", headers })).status, 200);
}

test("a deleted username is not recreated while a JSON ownership store is unreadable", { timeout: 600_000 }, async (t) => {
  for (const [label, [fileName, build]] of Object.entries(RETAINED)) {
    await t.test(label, { timeout: 120_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "false");
      await createAndDelete(server);
      const file = path.join(server.data, fileName);
      const intact = fs.readFileSync(file);
      fs.writeFileSync(file, "{");
      const response = await server.createUser("agent");
      assert.equal(response.status, 503, `${label} could not be read: ${response.status} ${response.body}`);
      fs.writeFileSync(file, intact);
      assert.equal((await server.createUser("agent")).status, 409);
    });
  }
});

test("a deleted username is not recreated while a SQLite ownership store is unreadable", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  for (const fallback of ["false", "true"]) {
    await t.test(`JSON read fallback ${fallback}`, { timeout: 300_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "true", fallback);
      await createAndDelete(server);
      const Database = require("better-sqlite3");
      for (const table of ["folders", "file_permissions", "encrypted_files", "public_links", "pending_uploads"]) {
        const rename = (from, to) => {
          const db = new Database(path.join(server.data, "rootark.sqlite"));
          try { db.exec(`ALTER TABLE ${from} RENAME TO ${to}`); } finally { db.close(); }
        };
        rename(table, `${table}_away`);
        await assertRecreationUnconfirmed(server, table);
        rename(`${table}_away`, table);
      }
    });
  }
});

// Well-formed JSON with the wrong shape says nothing about ownership either.
const WRONG_SHAPE = {
  "folder ownership": ["null", "{}", "[null]", '[{"id":"kept","createdBy":["agent"]}]'],
  "file ownership": ["null", "[]", '"agent"', '{"root/private.txt":null}', '{"root/private.txt":{"owner":["agent"]}}'],
  "encrypted file key access": ["null", "[]", '{"root/secret.bin":[]}', '{"root/secret.bin":{"accessControl":{"authorizedUsers":"agent"}}}'],
  "public link": ["null", "[]", `{"${"a".repeat(48)}":null}`],
  "pending upload": ["null", "[]", '{"root/waiting.txt":"agent"}'],
  "synced object": ["null", "{}", '{"version":2,"users":[]}', '{"version":2,"users":{"agent":null}}', '{"version":2,"users":{"agent":{"objects":[]}}}'],
  "synced version history": ['{"version":2,"users":{"agent":{"versions":"kept"}}}'],
};

test("a deleted username is not recreated while a JSON ownership store has the wrong shape", { timeout: 600_000 }, async (t) => {
  for (const [label, [fileName, build]] of Object.entries(RETAINED)) {
    await t.test(label, { timeout: 120_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "false");
      await createAndDelete(server);
      const file = path.join(server.data, fileName);
      const intact = fs.readFileSync(file);
      for (const content of WRONG_SHAPE[label]) {
        fs.writeFileSync(file, content);
        await assertRecreationUnconfirmed(server, `${label} ${content}`);
      }
      fs.writeFileSync(file, intact);
      assert.equal((await server.createUser("agent")).status, 409);
    });
  }
});

// existsSync() answers false for any stat failure, not only for a missing file.
test("a deleted username is not recreated while an ownership store cannot be inspected", { timeout: 300_000, skip: process.platform === "win32" }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  const server = await startServer(t, fileName, build, "false");
  await createAndDelete(server);
  const file = path.join(server.data, fileName);
  fs.rmSync(file);
  fs.symlinkSync(file, file);
  await assertRecreationUnconfirmed(server, "self-referencing link");
});

test("a deleted username is not recreated while a SQLite ownership row is corrupt", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  const server = await startServer(t, fileName, build, "true", "false");
  await createAndDelete(server);
  const Database = require("better-sqlite3");
  const run = (sql, ...params) => {
    const db = new Database(path.join(server.data, "rootark.sqlite"));
    try { db.prepare(sql).run(...params); } finally { db.close(); }
  };
  run("INSERT OR IGNORE INTO folders (id, name, created_at, updated_at, is_root) VALUES ('root', 'Root', 'x', 'x', 1)");
  for (const [table, columns, values] of [
    ["file_permissions", "allowed_users_json", []],
    ["encrypted_files", "encryption_level, metadata_json", ["server-key"]],
  ]) {
    for (const corrupt of ["{", "null", "[]"]) {
      const row = ["root", "row.bin", ...values, corrupt, "x", "x"];
      run(`INSERT INTO ${table} (folder_id, file_name, ${columns}, created_at, updated_at) VALUES (${row.map(() => "?").join(", ")})`, ...row);
      await assertRecreationUnconfirmed(server, `${table} ${corrupt}`);
      run(`DELETE FROM ${table}`);
    }
  }
});

// Grant maps are keyed by account name, so a name may equal an ownership field.
test("accounts named like ownership fields do not make ownership unreadable", { timeout: 300_000 }, async (t) => {
  const grants = () => ({ "root/shared.txt": { public: false, owner: "admin", users: { owner: { read: true }, authorizedUsers: { read: true } } } });
  const server = await startServer(t, "file-permissions.json", grants, "false");
  await createAndDelete(server);
  fs.writeFileSync(path.join(server.data, "file-permissions.json"), JSON.stringify(grants()));
  const recreated = await server.createUser("agent");
  assert.equal(recreated.status, 201, recreated.body);
});

test("a deleted username is not recreated while a retained direct grant still names it", { timeout: 600_000 }, async (t) => {
  const staleGrants = [
    ["file user grant", "file-permissions.json", {
      "root/shared.txt": { public: false, owner: "admin", users: { agent: { read: true } } },
    }],
    ["legacy file allowedUsers grant", "file-permissions.json", {
      "root/shared.txt": { public: false, owner: "admin", allowedUsers: "agent, peer" },
    }],
    ["folder user grant", "folders.json", [
      { id: "root", name: "Root", isRoot: true, createdBy: "sistema" },
      { id: "shared", name: "Shared", createdBy: "admin", users: { agent: { read: true } } },
    ]],
    ["legacy folder allowedUsers grant", "folders.json", [
      { id: "root", name: "Root", isRoot: true, createdBy: "sistema" },
      { id: "shared", name: "Shared", createdBy: "admin", allowedUsers: ["agent"] },
    ]],
    ["account share recipient", "account-shares.json", {
      admin: { users: { agent: { read: true } } },
    }],
    ["account share owner named users", "account-shares.json", {
      users: { users: { agent: { read: true } } },
    }],
    ["account share retained for deleted owner", "account-shares.json", {
      agent: { users: { peer: { read: true } } },
    }],
    ["account group share retained for deleted owner", "account-shares.json", {
      agent: { users: {}, groupIds: ["team"] },
    }],
  ];

  for (const [label, fileName, content] of staleGrants) {
    await t.test(label, { timeout: 300_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, () => ({}), "false");
      await createAndDelete(server);
      fs.writeFileSync(path.join(server.data, fileName), JSON.stringify(content));
      const response = await server.createUser("agent");
      assert.equal(response.status, 409, `${response.status} ${response.body}`);
    });
  }
});

test("reserved account-share owner names do not block unrelated recreation", { timeout: 300_000 }, async (t) => {
  const server = await startServer(t, "account-shares.json", () => ({}), "false");
  await createAndDelete(server);
  const shares = {
    owner: { users: { peer: { read: true } } },
    createdBy: { users: { peer: { read: true } } },
    uploadedBy: { users: { peer: { read: true } } },
    authorizedUsers: { users: { peer: { read: true } } },
    users: { users: { peer: { read: true } } },
    allowedUsers: { users: { peer: { read: true } } },
  };
  fs.writeFileSync(path.join(server.data, "account-shares.json"), JSON.stringify(shares));

  const response = await server.createUser("agent");
  assert.equal(response.status, 201, response.body);
});

test("a deleted username is not recreated when account-share state is unreadable", { timeout: 300_000 }, async (t) => {
  const server = await startServer(t, "file-permissions.json", () => ({}), "false");
  await createAndDelete(server);
  fs.writeFileSync(path.join(server.data, "account-shares.json"), "{");

  const response = await server.createUser("agent");
  assert.equal(response.status, 503, response.body);
});

test("a deleted username is not recreated while the deletion history cannot be inspected", { timeout: 300_000, skip: process.platform === "win32" }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  const server = await startServer(t, fileName, build, "false");
  await createAndDelete(server);
  const history = path.join(server.data, "user-generations.local.json");
  fs.rmSync(history);
  fs.symlinkSync(history, history);
  await assertRecreationUnconfirmed(server, "self-referencing history link");
});

// An array coerces to the same object key as the name inside it.
test("a username that is not text is refused", { timeout: 300_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  const server = await startServer(t, fileName, build, "false");
  await createAndDelete(server);
  for (const username of [["agent"], { name: "agent" }, 7]) {
    const response = await server.createUser(username);
    assert.equal(response.status, 400, `${JSON.stringify(username)}: ${response.body}`);
  }
});

// Legacy rows keep the owner only in metadata_json, with the ownership column empty.
test("a deleted username is not recreated while a legacy SQLite row's owner cannot be parsed", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  const server = await startServer(t, fileName, build, "true", "false");
  await createAndDelete(server);
  const Database = require("better-sqlite3");
  const run = (sql, ...params) => {
    const db = new Database(path.join(server.data, "rootark.sqlite"));
    try { db.prepare(sql).run(...params); } finally { db.close(); }
  };
  run("INSERT OR IGNORE INTO folders (id, name, created_at, updated_at, is_root) VALUES ('root', 'Root', 'x', 'x', 1)");
  for (const [table, field, insert] of [
    ["public_links", "createdBy", `INSERT INTO public_links (token, folder_id, file_name, created_at, expires_at, metadata_json)
      VALUES ('${"b".repeat(48)}', 'root', 'row.bin', 'x', '2999-01-01T00:00:00.000Z', ?)`],
    ["pending_uploads", "uploadedBy", `INSERT INTO pending_uploads (id, file_name, folder_id, uploaded_at, metadata_json)
      VALUES ('root/row.bin', 'row.bin', 'root', 'x', ?)`],
  ]) {
    for (const corrupt of ["{", "null", "[]"]) {
      run(insert, corrupt);
      await assertRecreationUnconfirmed(server, `${table} ${corrupt}`);
      run(`DELETE FROM ${table}`);
    }
    run(insert, JSON.stringify({ [field]: "agent" }));
    const refused = await server.createUser("agent");
    assert.equal(refused.status, 409, `${table} metadata owner: ${refused.body}`);
    run(`DELETE FROM ${table}`);
  }
  // With the owner in its column, unrelated corrupt metadata leaves ownership known.
  run(`INSERT INTO pending_uploads (id, file_name, folder_id, uploaded_by, uploaded_at, metadata_json)
    VALUES ('root/row.bin', 'row.bin', 'root', 'admin', 'x', '{')`);
  const created = await server.createUser("agent");
  assert.equal(created.status, 201, created.body);
});

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf-8"));
const remove = ({ port, headers }, username) => request(port, `/users/${encodeURIComponent(username)}`, { method: "DELETE", headers });

// JSON accounts keep surrounding spaces, and resources are owned by that exact name.
test("a deleted JSON account with surrounding spaces keeps its identity in the deletion history", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  for (const name of ["agent ", " agent"]) {
    await t.test(JSON.stringify(name), { timeout: 300_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "false");
      const store = path.join(server.data, fileName);
      const history = path.join(server.data, "user-generations.local.json");
      assert.equal((await server.createUser(name)).status, 201);
      fs.writeFileSync(store, JSON.stringify(build(name)));
      assert.equal((await remove(server, name)).status, 200);
      assert.ok(Object.hasOwn(readJson(history), name), "history must record the persisted identity");
      const recreated = await server.createUser(name);
      assert.equal(recreated.status, 409, recreated.body);

      // Older histories recorded only the trimmed name.
      fs.writeFileSync(history, JSON.stringify({ agent: 3 }));
      const legacy = await server.createUser(name);
      assert.equal(legacy.status, 409, `legacy history: ${legacy.body}`);
      // Sessions of the deleted account must not match the new one.
      fs.writeFileSync(store, "{}");
      assert.equal((await server.createUser(name)).status, 201);
      const account = readJson(path.join(server.data, "users.local.json")).find((user) => user.username === name);
      assert.equal(account.sessionVersion, 4);
    });
  }
});

// SQLite persists the trimmed name, so that is the identity a new account would receive.
test("surrounding spaces do not hand a deleted name to a SQLite account", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  await t.test("deleted in SQLite", { timeout: 300_000 }, async (subtest) => {
    const server = await startServer(subtest, fileName, build, "true");
    await createAndDelete(server);
    const response = await server.createUser(" agent ");
    assert.equal(response.status, 409, response.body);
  });
  await t.test("deleted only in the JSON history", { timeout: 300_000 }, async (subtest) => {
    const server = await startServer(subtest, fileName, build, "true");
    fs.writeFileSync(path.join(server.data, "user-generations.local.json"), JSON.stringify({ agent: 0 }));
    const response = await server.createUser(" agent ");
    assert.equal(response.status, 409, response.body);
  });
});
