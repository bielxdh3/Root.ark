"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const uiSource = fs.readFileSync(path.join(__dirname, "..", "public", "client", "rootark-ui.js"), "utf8");

function extractFunction(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, `missing function boundary: ${endMarker}`);
  return source.slice(start, end).trim();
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
}

test("a later dialog close request cancels instead of reusing a prior confirmation", async () => {
  const element = new FakeDialog();
  const document = {
    activeElement: null,
    getElementById: (id) => id === "app-dialog" ? element : null,
    addEventListener() {},
    removeEventListener() {},
  };
  const dialog = vm.runInNewContext(`(${extractFunction(
    uiSource,
    "function dialog(options) {",
    "\n  function redirectToLogin()",
  )})`, {
    document,
    escape: (value) => String(value == null ? "" : value),
    FormData: FakeFormData,
  });

  const selected = dialog({ title: "Links públicos", confirmLabel: "Selecionar" });
  element.form.listeners.get("submit")({ preventDefault() {} });
  assert.ok(await selected instanceof FakeFormData, "submitting the selection dialog returns its form");

  const confirmation = dialog({ title: "Revogar link público?", confirmLabel: "Revogar link" });
  element.requestClose();

  assert.equal(await confirmation, null, "Escape must cancel the revocation dialog without reusing the previous result");
});
