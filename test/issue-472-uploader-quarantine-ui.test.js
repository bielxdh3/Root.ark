"use strict";

// Issue #472: an uploader without manageUsers sees their own held uploads in the workspace.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-workspace.js"), "utf8");
const uiSource = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-ui.js"), "utf8");

function loadQuarantineReasonFormatter() {
  const context = {
    document: { addEventListener() {}, documentElement: { dataset: {} } },
    localStorage: { getItem: () => null },
    window: {},
  };
  vm.runInNewContext(uiSource, context);
  return context.window.RootarkUI.formatQuarantineReason;
}

const formatQuarantineReason = loadQuarantineReasonFormatter();

async function renderWorkspace(user, quarantineItems) {
  let rendered = "";
  const requested = [];
  const context = {
    document: { forms: [], addEventListener() {}, getElementById: (id) => id === "app-root" ? { addEventListener() {}, contains: () => true } : null },
    Event: function Event() {},
    window: {
      addEventListener() {},
      dispatchEvent() {},
      location: { hash: "", protocol: "http:", host: "rootark.test", pathname: "/index.html", search: "" },
      RootarkApi: {
        query: (pathname) => pathname,
        get: async (pathname) => {
          requested.push(pathname);
          if (pathname === "/folders") return [{ id: "root", name: "Arquivos", isRoot: true }];
          if (pathname === "/list") return [];
          if (pathname === "/quarantine") return quarantineItems;
          return [];
        },
        post: async () => ({}),
      },
      RootarkUI: {
        escape: (value) => String(value || ""),
        formatBytes: (value) => `${value} B`,
        formatDate: (value) => `data:${value}`,
        formatQuarantineReason,
        getSession: async () => user,
        mount: ({ content }) => { rendered = content; },
        toast() {},
        redirectToLogin() {},
      },
    },
  };
  vm.runInNewContext(source, context);
  await new Promise((resolve) => setImmediate(resolve));
  return { rendered, requested };
}

test("issue #472: a regular uploader without manageUsers sees their own held item with name, reason, date and size", async () => {
  const item = { id: "q-own", originalFilename: "bloqueado.exe", uploader: "alice", folderId: "fa-secret", size: 2048, reason: "suspicious_extension", scanResult: { status: "suspicious" }, timestamp: "2026-12-31T12:00:00.000Z" };
  const { rendered, requested } = await renderWorkspace({ username: "alice", role: "user", permissions: { listFiles: true, upload: true } }, [item]);
  assert.ok(requested.includes("/quarantine"), "the workspace reads the own quarantine items route");
  const section = rendered.match(/<section class="panel" id="quarantine-section">[\s\S]*?<\/section>/)?.[0] || "";
  assert.match(section, /<th scope="col">Nome<\/th><th scope="col">Motivo<\/th><th scope="col">Data<\/th><th scope="col">Tamanho<\/th>/);
  assert.match(section, /<td data-label="Nome">bloqueado\.exe<\/td>/);
  assert.match(section, /<td data-label="Motivo">Extensão bloqueada<\/td>/);
  assert.match(section, /<td data-label="Data">data:2026-12-31T12:00:00\.000Z<\/td>/);
  assert.match(section, /<td data-label="Tamanho">2048 B<\/td>/);
  assert.doesNotMatch(section, /fa-secret|scanResult|suspicious<\/td>/);
});

test("issue #472: known quarantine reasons are readable and unknown codes stay hidden", () => {
  assert.equal(formatQuarantineReason("suspicious_extension"), "Extensão bloqueada");
  assert.equal(formatQuarantineReason("clamav_infected"), "Arquivo infectado");
  assert.equal(formatQuarantineReason("scan_failed_fail_closed"), "Falha na verificação");
  assert.equal(formatQuarantineReason("blocked"), "Bloqueado");
  assert.equal(formatQuarantineReason("unrecognized_internal_reason"), "");
});

test("issue #472: the workspace quarantine section shows only the signed-in uploader's full items", async () => {
  const own = { id: "q-own", originalFilename: "meu-arquivo.exe", uploader: "admin", folderId: "root", size: 10, reason: "own_reason", timestamp: "2026-12-31T00:00:00.000Z" };
  const reduced = { id: "q-other", size: 99, reason: "other_account_reason", timestamp: "2026-12-30T00:00:00.000Z" };
  const { rendered } = await renderWorkspace({ username: "admin", role: "admin", permissions: { listFiles: true, manageUsers: true } }, [own, reduced]);
  const section = rendered.match(/<section class="panel" id="quarantine-section">[\s\S]*?<\/section>/)?.[0] || "";
  assert.match(section, /meu-arquivo\.exe/);
  assert.doesNotMatch(section, /other_account_reason/);
  assert.match(section, /<td><\/td>/, "an unknown reason code does not leave an empty mobile label");
  assert.doesNotMatch(section, /data-label="Motivo"[^>]*><\/td>/);
  assert.doesNotMatch(section, /ENVIOS RETIDOS/);
  assert.equal((section.match(/<tr>/g) || []).length, 2, "one header row and one own item row");
});

test("issue #472: the workspace quarantine section omits its redundant overline", async () => {
  const item = { id: "q-empty-reason", originalFilename: "unknown-reason.bin", uploader: "alice", folderId: "fa-secret", size: 1, reason: "unrecognized_internal_reason", timestamp: "2026-12-31T12:00:00.000Z" };
  const { rendered } = await renderWorkspace({ username: "alice", role: "user", permissions: { listFiles: true, upload: true } }, [item]);
  const section = rendered.match(/<section class="panel" id="quarantine-section">[\s\S]*?<\/section>/)?.[0] || "";
  assert.match(section, /<h2 tabindex="-1">Em quarentena<\/h2>/);
  assert.doesNotMatch(section, /ENVIOS RETIDOS/);
  assert.match(section, /<td><\/td>/, "an empty reason cell has no data-label pseudo text");
  assert.doesNotMatch(section, /data-label="Motivo"/);
  assert.match(section, /<td data-label="Data">data:2026-12-31T12:00:00\.000Z<\/td>/);
  assert.match(section, /<td data-label="Tamanho">1 B<\/td>/);
});
