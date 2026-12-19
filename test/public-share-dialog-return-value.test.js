"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const uiSource = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-ui.js"), "utf8");
const workspaceSource = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-workspace.js"), "utf8");

function extractFunction(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, `missing function boundary: ${endMarker}`);
  return source.slice(start, end).trim();
}

function createDialog() {
  const element = new FakeDialog();
  const document = {
    activeElement: null,
    getElementById: (id) => id === "app-dialog" ? element : null,
    addEventListener() {},
    removeEventListener() {},
  };
  const definitions = uiSource.includes("let activeDialog = null;")
    ? extractFunction(uiSource, "let activeDialog = null;", "\n  function redirectToLogin()")
    : extractFunction(uiSource, "function dialog(options) {", "\n  function redirectToLogin()");
  const dialog = vm.runInNewContext(`(() => { ${definitions}; return dialog; })()`, {
    document,
    escape: (value) => String(value == null ? "" : value),
    FormData: FakeFormData,
  });
  return { dialog, element };
}

function createWorkspaceActions(dialog, api, errors) {
  const definitions = [
    extractFunction(workspaceSource, "async function dialogConfirm(options) {", "\n  async function chooseExpiration"),
    extractFunction(workspaceSource, "async function removeFolder(id, name) {", "\n  async function editFileAccess"),
    extractFunction(workspaceSource, "let shareManagementActive = false;", "\n  async function previewFile"),
  ].join("\n");
  return vm.runInNewContext(`(() => { ${definitions}; return { removeFolder, managePublicShares }; })()`, {
    api,
    ui: { dialog, toast() {} },
    esc: (value) => String(value == null ? "" : value),
    date: (value) => String(value),
    loadFolders: async () => {},
    loadFiles: async () => {},
    reportError: (error) => errors.push(error),
  });
}

class FakeForm {
  listeners = new Map();

  addEventListener(type, listener) {
    this.listeners.set(type, listener);
  }
}

class FakeDialog {
  listeners = new Map();
  returnValue = "";
  open = false;
  form = null;
  _innerHTML = "";

  set innerHTML(value) {
    this._innerHTML = value;
    this.form = value ? new FakeForm() : null;
  }

  get innerHTML() { return this._innerHTML; }

  querySelector(selector) {
    return selector === "form" ? this.form : null;
  }

  querySelectorAll() { return []; }

  addEventListener(type, listener, options = {}) {
    const listeners = this.listeners.get(type) || [];
    listeners.push({ listener, once: Boolean(options.once) });
    this.listeners.set(type, listeners);
  }

  removeEventListener(type, listener) {
    this.listeners.set(type, (this.listeners.get(type) || []).filter((entry) => entry.listener !== listener));
  }

  fire(type) {
    for (const entry of [...(this.listeners.get(type) || [])]) {
      entry.listener();
      if (entry.once) this.removeEventListener(type, entry.listener);
    }
  }

  showModal() { this.open = true; }

  close(result) {
    if (result !== undefined && result !== null) this.returnValue = result;
    this.open = false;
    this.fire("close");
  }

  requestClose() {
    this.fire("cancel");
    this.close();
  }
}

class FakeFormData {
  constructor(form) { this.form = form; }
  get(name) { return name === "shareId" ? "share-1" : null; }
}

test("a later dialog close request cancels instead of reusing a prior confirmation", async () => {
  const { dialog, element } = createDialog();

  const selected = dialog({ title: "Links públicos", confirmLabel: "Selecionar" });
  await Promise.resolve();
  element.form.listeners.get("submit")({ preventDefault() {} });
  assert.ok(await selected instanceof FakeFormData, "submitting the selection dialog returns its form");

  const confirmation = dialog({ title: "Revogar link público?", confirmLabel: "Revogar link" });
  await Promise.resolve();
  element.requestClose();

  assert.equal(await confirmation, null, "Escape must cancel the revocation dialog without reusing the previous result");
});

test("a delayed public-share list cannot send DELETE for an open folder confirmation", async () => {
  const { dialog, element } = createDialog();
  let resolveShares;
  const deleted = [];
  const errors = [];
  const api = {
    get(path) {
      assert.equal(path, "/share/manage");
      return new Promise((resolve) => { resolveShares = resolve; });
    },
    async delete(path) { deleted.push(path); },
  };
  const workspace = createWorkspaceActions(dialog, api, errors);
  const shareManagement = workspace.managePublicShares();
  const folderRemoval = workspace.removeFolder("folder-1", "Folder");
  const folderForm = element.form;
  assert.match(element.innerHTML, /Mover pasta para a lixeira/);

  resolveShares({ shares: [{
    id: "share-1",
    fileName: "Document",
    expiresAt: "2099-01-01T00:00:00.000Z",
    maxViews: 0,
    maxDownloads: 0,
    passwordProtected: false,
  }] });
  await new Promise((resolve) => setImmediate(resolve));

  if (element.innerHTML.includes("Links públicos")) {
    element.form.listeners.get("submit")({ preventDefault() {} });
  } else {
    assert.equal(element.form, folderForm, "the folder confirmation keeps its form while the list waits");
    element.requestClose();
    await folderRemoval;
    assert.equal(deleted.length, 0, "canceling the folder prompt must not send its DELETE");
    await new Promise((resolve) => setImmediate(resolve));
    assert.match(element.innerHTML, /Links públicos/, "the queued share list should open after the folder prompt closes");
    element.form.listeners.get("submit")({ preventDefault() {} });
  }

  await new Promise((resolve) => setImmediate(resolve));
  assert.match(element.innerHTML, /Revogar link público/);
  element.requestClose();
  await Promise.all([shareManagement, folderRemoval]);
  assert.deepEqual(deleted, [], "selecting a public link must not send DELETE /folders/:id");
  assert.deepEqual(errors, []);
});
