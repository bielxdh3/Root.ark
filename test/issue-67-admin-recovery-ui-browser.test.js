"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const PUBLIC_ROOT = fs.realpathSync(path.join(ROOT, "public"));
const EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const SCREENSHOT_DIRECTORY = process.env.ROOTARK_ISSUE_67_SCREENSHOT_DIR;
const HOUR_MS = 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;

const page = `<!doctype html>
<html lang="pt-BR">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="/styles/app.css">
  </head>
  <body data-rootark-view="admin">
    <div id="app-root"></div>
    <script>window.WebSocket = undefined;</script>
    <script src="/client/rootark-ui.js"></script>
    <script src="/__issue-67-api.js"></script>
    <script src="/client/rootark-management.js"></script>
  </body>
</html>`;

const apiSource = `(() => {
  const defaults = {
    recoveryRetentionMs: 24 * 60 * 60 * 1000,
    maxDestructive: 200,
    maxPerObject: 16,
    burstWindowMs: 10 * 60 * 1000,
  };
  const minimums = {
    recoveryRetentionMs: 60 * 60 * 1000,
    maxDestructive: 1,
    maxPerObject: 1,
    burstWindowMs: 60 * 1000,
  };
  const copy = (value) => JSON.parse(JSON.stringify(value));
  let current = copy(defaults);
  window.__issue67Calls = [];
  window.RootarkApi = {
    query(route, params) { return route + "?" + new URLSearchParams(params).toString(); },
    async get(route) {
      if (route === "/auth/me") {
        return { username: "admin", role: "admin", permissions: { manageUsers: true } };
      }
      if (route === "/users") return [{ username: "admin", role: "admin", permissions: { manageUsers: true } }];
      if (route === "/groups" || route === "/quarantine" || route === "/folders" || route === "/list") return [];
      if (route === "/admin/sync-recovery") {
        return { ...copy(current), defaults: copy(defaults), minimums: copy(minimums) };
      }
      return [];
    },
    async put(route, body) {
      if (route !== "/admin/sync-recovery") return {};
      current = copy(body);
      window.__issue67Calls.push({ route, body: copy(body) });
      return { ...copy(current), defaults: copy(defaults), minimums: copy(minimums) };
    },
    async post() { return {}; },
    async delete() { return {}; },
  };
})();`;

function waitFor(check, label, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  return (async () => {
    while (Date.now() < deadline) {
      const value = await check();
      if (value) return value;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error(`Edge UI did not reach ${label}`);
  })();
}

function readDebugPort(profile) {
  const file = path.join(profile, "DevToolsActivePort");
  if (!fs.existsSync(file)) return null;
  const port = Number(fs.readFileSync(file, "utf8").split(/\r?\n/, 1)[0]);
  return Number.isInteger(port) && port > 0 ? port : null;
}

test("real Edge verifies issue #67 admin recovery settings and warning at 1280 and 375 px", {
  skip: process.platform !== "win32",
  timeout: 120_000,
}, async (t) => {
  assert.equal(process.platform, "win32", "the required visual capture runs on the Windows Edge gate");
  assert.ok(fs.existsSync(EDGE), "Microsoft Edge is required for issue #67 screenshots");

  const staticServer = http.createServer((request, response) => {
    const url = new URL(request.url || "/", "http://127.0.0.1");
    if (url.pathname === "/") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(page);
      return;
    }
    if (url.pathname === "/__issue-67-api.js") {
      response.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
      response.end(apiSource);
      return;
    }
    let requestedPath;
    try { requestedPath = decodeURIComponent(url.pathname); }
    catch { response.writeHead(400).end(); return; }
    const filePath = path.resolve(PUBLIC_ROOT, `.${requestedPath}`);
    if (!filePath.startsWith(PUBLIC_ROOT + path.sep)) {
      response.writeHead(404).end();
      return;
    }
    let descriptor;
    let contents;
    try {
      const canonicalPath = fs.realpathSync(filePath);
      if (!canonicalPath.startsWith(PUBLIC_ROOT + path.sep)) {
        response.writeHead(404).end();
        return;
      }
      descriptor = fs.openSync(canonicalPath, "r");
      if (!fs.fstatSync(descriptor).isFile()) {
        response.writeHead(404).end();
        return;
      }
      contents = fs.readFileSync(descriptor);
    } catch {
      response.writeHead(404).end();
      return;
    } finally {
      if (descriptor !== undefined) fs.closeSync(descriptor);
    }
    const contentTypes = {
      ".css": "text/css; charset=utf-8",
      ".js": "application/javascript; charset=utf-8",
      ".svg": "image/svg+xml",
    };
    response.writeHead(200, { "content-type": contentTypes[path.extname(filePath).toLowerCase()] || "application/octet-stream" });
    response.end(contents);
  });
  await new Promise((resolve) => staticServer.listen(0, "127.0.0.1", resolve));

  const profileRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-67-edge-"));
  const profile = path.join(profileRoot, "profile");
  const screenshotDirectory = SCREENSHOT_DIRECTORY
    ? path.resolve(SCREENSHOT_DIRECTORY)
    : path.join(profileRoot, "screenshots");
  fs.mkdirSync(screenshotDirectory, { recursive: true });
  let edge;
  let socket;
  try {
    edge = spawn(EDGE, ["--headless=new", "--disable-gpu", "--disable-extensions", "--no-first-run",
      "--no-default-browser-check", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], {
      stdio: "ignore", windowsHide: true,
    });
    const debugPort = await waitFor(() => readDebugPort(profile), "the Edge DevTools port", 15_000);
    const tabs = await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json();
    const tab = tabs.find((item) => item.type === "page");
    assert.ok(tab?.webSocketDebuggerUrl, "Edge exposes a page target");
    socket = new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", reject, { once: true });
    });

    const pending = new Map();
    let nextId = 0;
    const pageErrors = [];
    socket.addEventListener("message", ({ data }) => {
      const message = JSON.parse(data);
      if (!message.id) {
        if (message.method === "Runtime.exceptionThrown") pageErrors.push("browser exception");
        return;
      }
      const item = pending.get(message.id);
      if (!item) return;
      pending.delete(message.id);
      if (message.error) item.reject(new Error("Edge DevTools command failed"));
      else item.resolve(message.result);
    });
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
    let documentObjectId;
    const bindDocument = async () => {
      const result = await send("Runtime.evaluate", { expression: "document", returnByValue: false });
      documentObjectId = result.result?.objectId;
      if (!documentObjectId) throw new Error("Issue #67 document target is unavailable");
    };
    const callDocument = async (functionDeclaration, args = []) => {
      const result = await send("Runtime.callFunctionOn", {
        objectId: documentObjectId,
        functionDeclaration,
        arguments: args.map((value) => ({ value })),
        returnByValue: true,
        awaitPromise: true,
      });
      if (result.exceptionDetails) throw new Error("Issue #67 browser interaction failed");
      return result.result?.value;
    };
    const evaluate = async (expression) => {
      const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (result.exceptionDetails) throw new Error("Issue #67 browser interaction failed");
      return result.result?.value;
    };
    const capture = async (name) => {
      const image = await send("Page.captureScreenshot", { format: "png", fromSurface: true, captureBeyondViewport: false });
      fs.writeFileSync(path.join(screenshotDirectory, name), Buffer.from(image.data, "base64"));
    };
    const setInput = (selector, value) => callDocument(
      "function(selector, value) { const input = this.querySelector(selector); if (!input) return false; input.value = String(value); input.dispatchEvent(new Event('input', { bubbles: true })); return true; }",
      [selector, value]);
    const warningState = () => callDocument(
      "function() { const warning = this.querySelector('#sync-recovery-warning'); return { hidden: warning?.hidden ?? null, text: warning?.textContent ?? null }; }");
    const origin = `http://127.0.0.1:${staticServer.address().port}`;
    await send("Page.enable");
    await send("Runtime.enable");

    for (const viewport of [{ width: 1280, mobile: false }, { width: 375, mobile: true }]) {
      await send("Emulation.setDeviceMetricsOverride", {
        width: viewport.width, height: 900, deviceScaleFactor: 1, mobile: viewport.mobile,
        screenWidth: viewport.width, screenHeight: 900,
      });
      await send("Page.navigate", { url: origin });
      await waitFor(() => evaluate('Boolean(document.querySelector("link[rel=stylesheet]")?.sheet && document.querySelector("#sync-recovery-form"))'),
        `${viewport.width}px admin recovery form`);
      await bindDocument();
      await evaluate("document.fonts.ready.then(() => true)");
      assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true,
        `admin recovery form fits the ${viewport.width}px viewport`);

      const initial = await callDocument(`function() {
        const form = this.querySelector('#sync-recovery-form');
        if (!form) return null;
        return {
          retention: form.querySelector('#sync-recovery-retention-hours')?.value,
          window: form.querySelector('#sync-recovery-window-minutes')?.value,
          maxDestructive: form.querySelector('#sync-recovery-max-destructive')?.value,
          maxPerObject: form.querySelector('#sync-recovery-max-per-object')?.value,
          visibleParagraphs: Array.from(form.querySelectorAll('p')).filter((item) => !item.hidden && item.textContent.trim()).length,
        };
      }`);
      assert.deepEqual(initial, {
        retention: "24", window: "10", maxDestructive: "200", maxPerObject: "16", visibleParagraphs: 0,
      }, "settings loads current values without filler text");
      assert.deepEqual(await warningState(), { hidden: true, text: "" }, "default or stronger values show no warning");
      assert.deepEqual(await callDocument(`function() {
        return {
          warningLive: this.querySelector('#sync-recovery-warning')?.getAttribute('aria-live'),
          feedbackLive: this.querySelector('#sync-recovery-feedback')?.getAttribute('aria-live'),
        };
      }`), { warningLive: "polite", feedbackLive: "polite" }, "warning and save feedback are live regions");
      await callDocument("function() { this.querySelector('#sync-recovery-section')?.scrollIntoView({ block: 'start' }); }");
      await capture(`admin-recovery-${viewport.width}.png`);

      assert.equal(await setInput("#sync-recovery-retention-hours", 12), true);
      const weakRetention = await warningState();
      assert.equal(weakRetention.hidden, false, "a shorter recovery window shows the weaker-value warning");
      assert.ok(weakRetention.text.length > 0);
      assert.equal(await setInput("#sync-recovery-retention-hours", 24), true);
      assert.equal((await warningState()).hidden, true, "restoring the default hides the warning");
      assert.equal(await setInput("#sync-recovery-max-destructive", 250), true);
      assert.equal((await warningState()).hidden, false, "a higher pause threshold shows the weaker-value warning");
      assert.equal(await setInput("#sync-recovery-max-destructive", 200), true);
      assert.equal((await warningState()).hidden, true);
      assert.equal(await setInput("#sync-recovery-window-minutes", 5), true);
      assert.equal((await warningState()).hidden, false, "a shorter pause window shows the weaker-value warning");
      assert.equal(await setInput("#sync-recovery-window-minutes", 10), true);
      assert.equal((await warningState()).hidden, true);

      assert.equal(await setInput("#sync-recovery-retention-hours", 12), true);
      assert.equal(await setInput("#sync-recovery-window-minutes", 5), true);
      assert.equal(await setInput("#sync-recovery-max-destructive", 250), true);
      assert.equal(await setInput("#sync-recovery-max-per-object", 20), true);
      assert.equal((await warningState()).hidden, false);
      await callDocument("function() { this.querySelector('#sync-recovery-section')?.scrollIntoView({ block: 'start' }); }");
      await capture(`admin-recovery-warning-${viewport.width}.png`);
      assert.equal(await callDocument(
        "function() { const button = this.querySelector('#sync-recovery-form button[type=submit]'); if (!button) return false; button.click(); return true; }"), true);
      await waitFor(() => evaluate("window.__issue67Calls.length === 1"), "recovery policy save request");
      const call = await evaluate("window.__issue67Calls[0]");
      assert.equal(call.route, "/admin/sync-recovery");
      assert.deepEqual(call.body, {
        recoveryRetentionMs: 12 * HOUR_MS,
        maxDestructive: 250,
        maxPerObject: 20,
        burstWindowMs: 5 * MINUTE_MS,
      });
      assert.equal((await warningState()).hidden, false, "a saved weaker policy stays visibly warned");
      await waitFor(() => callDocument(`function() {
        const feedback = this.querySelector('#sync-recovery-feedback');
        return feedback?.textContent === 'Política salva.' && feedback.hidden === false;
      }`), "recovery policy save confirmation");
      assert.deepEqual(await callDocument(`function() {
        const feedback = this.querySelector('#sync-recovery-feedback');
        return { text: feedback?.textContent, className: feedback?.className, hidden: feedback?.hidden, role: feedback?.getAttribute('role') };
      }`), {
        text: "Política salva.", className: "visually-hidden", hidden: false, role: "status",
      }, "saving announces confirmation without adding visible filler text");
    }
    assert.deepEqual(pageErrors, [], "the real admin page has no browser exceptions");
    const screenshots = fs.readdirSync(screenshotDirectory).filter((name) => name.endsWith(".png"));
    assert.equal(screenshots.length, 4, "desktop and 375px admin recovery states are captured");
  } catch (error) {
    t.diagnostic("ISSUE67_ADMIN_UI_STAGE_V1 failed");
    throw error;
  } finally {
    socket?.close();
    if (edge?.pid) {
      try { execFileSync("taskkill", ["/PID", String(edge.pid), "/T", "/F"], { stdio: "ignore", timeout: 10_000 }); }
      catch (_) { edge.kill(); }
    }
    staticServer.closeAllConnections();
    staticServer.close();
    staticServer.unref();
    fs.rmSync(profileRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
  }
});