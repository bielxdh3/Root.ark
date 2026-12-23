"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

test("name and extension search fields both describe the encrypted-file restriction", async () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-workspace.js"), "utf8");
  let rendered = "";
  const context = {
    document: { forms: [], addEventListener() {}, getElementById: (id) => id === "app-root" ? { addEventListener() {}, contains: () => true } : null },
    Event: function Event() {},
    window: {
      addEventListener() {},
      dispatchEvent() {},
      location: { hash: "", protocol: "http:", host: "rootark.test" },
      RootarkApi: {
        query: (pathname) => pathname,
        get: async (pathname) => pathname === "/folders" ? [{ id: "root", name: "Arquivos", isRoot: true }] : [],
      },
      RootarkUI: {
        escape: (value) => String(value || ""),
        formatBytes: String,
        formatDate: () => "",
        getSession: async () => ({ username: "tester", role: "user", permissions: { listFiles: true } }),
        mount: ({ content }) => { rendered = content; },
        toast() {},
        redirectToLogin() {},
      },
    },
  };

  vm.runInNewContext(source, context);
  await new Promise((resolve) => setImmediate(resolve));

  assert.match(rendered, /id="search-protected-note"/);
  for (const field of ["q", "extension"]) {
    const input = rendered.match(new RegExp(`<input[^>]*name="${field}"[^>]*>`))?.[0];
    assert.match(String(input), /aria-describedby="search-protected-note"/, field);
  }
});
