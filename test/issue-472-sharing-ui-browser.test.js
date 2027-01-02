"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const PUBLIC = path.join(ROOT, "public");
const PUBLIC_ROOT = fs.realpathSync(PUBLIC);
const EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const SCREENSHOT_DIRECTORY = process.env.ROOTARK_ISSUE_472_SCREENSHOT_DIR;

const page = `<!doctype html>
<html lang="pt-BR">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="/styles/app.css">
  </head>
  <body>
    <div id="app-root"></div>
    <script>window.WebSocket = undefined;</script>
    <script src="/client/rootark-ui.js"></script>
    <script src="/__issue-472-api.js"></script>
    <script src="/client/rootark-workspace.js"></script>
  </body>
</html>`;

const apiSource = `(() => {
  const state = {
    file: { users: {}, groupIds: [], public: false },
    folder: { users: {}, groupIds: [] },
    account: { users: {}, groupIds: [] },
  };
  const copy = (value) => JSON.parse(JSON.stringify(value));
  window.__issue472ShareState = state;
  window.__issue472ShareCalls = [];
  window.RootarkApi = {
    query(route, params) { return route + "?" + new URLSearchParams(params).toString(); },
    async get(route) {
      const url = new URL(route, window.location.href);
      if (url.pathname === "/auth/me") {
        return { username: "alice", role: "user", permissions: { listFiles: true } };
      }
      if (url.pathname === "/folders") {
        return [
          { id: "root", name: "Meu espaço", isRoot: true, canEdit: true, canManageAccess: true },
          { id: "folder-1", name: "Projetos", isRoot: false, canEdit: true, canManageAccess: true,
            shared: Object.keys(state.folder.users).length > 0 },
        ];
      }
      if (url.pathname === "/list") {
        return [{ name: "relatorio.txt", folderId: "root", owner: "alice", canManageAccess: true,
          size: 12, type: "text/plain", uploadedAt: "2026-12-31T00:00:00.000Z" }];
      }
      if (url.pathname === "/file-access") {
        return { owner: "alice", eligibleUsers: [{ username: "bob" }], users: copy(state.file.users),
          groupIds: copy(state.file.groupIds), groups: [], public: state.file.public, inherited: false };
      }
      if (url.pathname === "/folders/folder-1/access") {
        return { owner: "alice", eligibleUsers: [{ username: "bob" }], users: copy(state.folder.users),
          groupIds: copy(state.folder.groupIds), groups: [] };
      }
      if (url.pathname === "/account-access") {
        return { eligibleUsers: ["bob"], users: copy(state.account.users),
          groupIds: copy(state.account.groupIds), groups: [] };
      }
      if (url.pathname === "/quarantine") {
        return [{ id: "q-own", originalFilename: "bloqueado.exe", uploader: "alice", folderId: "root",
          size: 2048, reason: "suspicious_extension", scanResult: { status: "suspicious" },
          timestamp: "2026-12-31T12:00:00.000Z" }];
      }
      return [];
    },
    async put(route, body) {
      const pathname = new URL(route, window.location.href).pathname;
      if (pathname === "/file-access") state.file = copy(body);
      else if (pathname === "/folders/folder-1/access") state.folder = copy(body);
      else if (pathname === "/account-access") state.account = copy(body);
      window.__issue472ShareCalls.push({ route: pathname, body: copy(body) });
      return {};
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

test("real Edge verifies issue #472 file, folder, and account sharing and revocation at 1280 and 375 px", {
  skip: process.platform !== "win32",
  timeout: 120_000,
}, async (t) => {
  assert.equal(process.platform, "win32", "the required visual capture runs on the Windows Edge gate");
  assert.ok(fs.existsSync(EDGE), "Microsoft Edge is required for issue #472 screenshots");

  const staticServer = http.createServer((request, response) => {
    const url = new URL(request.url || "/", "http://127.0.0.1");
    if (url.pathname === "/") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(page);
      return;
    }
    if (url.pathname === "/__issue-472-api.js") {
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
      ".png": "image/png",
      ".webp": "image/webp",
      ".woff": "font/woff",
      ".woff2": "font/woff2",
    };
    const contentType = contentTypes[path.extname(filePath).toLowerCase()] || "application/octet-stream";
    response.writeHead(200, { "content-type": contentType });
    response.end(contents);
  });
  await new Promise((resolve) => staticServer.listen(0, "127.0.0.1", resolve));

  const profileRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-472-edge-"));
  const profile = path.join(profileRoot, "profile");
  const screenshotDirectory = SCREENSHOT_DIRECTORY
    ? path.resolve(SCREENSHOT_DIRECTORY)
    : path.join(profileRoot, "screenshots");
  fs.mkdirSync(screenshotDirectory, { recursive: true });
  let edge;
  let socket;
  let activeStage = "setup";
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
      if (!documentObjectId) throw new Error("Issue #472 document target is unavailable");
    };
    const callDocument = async (functionDeclaration, args = []) => {
      const result = await send("Runtime.callFunctionOn", {
        objectId: documentObjectId,
        functionDeclaration,
        arguments: args.map((value) => ({ value })),
        returnByValue: true,
        awaitPromise: true,
      });
      if (result.exceptionDetails) throw new Error("Issue #472 browser interaction failed");
      return result.result?.value;
    };
    const hasSelector = (selector) => callDocument(
      "function(selector) { return Boolean(this.querySelector(selector)); }", [selector]);
    const isChecked = (selector) => callDocument(
      "function(selector) { return this.querySelector(selector)?.checked ?? false; }", [selector]);
    const evaluate = async (expression) => {
      const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (result.exceptionDetails) throw new Error("Issue #472 browser interaction failed");
      return result.result?.value;
    };
    const click = (selector) => callDocument(
      "function(selector) { const element = this.querySelector(selector); if (!element) return false; element.click(); return true; }", [selector]);
    const capture = async (name) => {
      const image = await send("Page.captureScreenshot", { format: "png", fromSurface: true, captureBeyondViewport: false });
      fs.writeFileSync(path.join(screenshotDirectory, name), Buffer.from(image.data, "base64"));
    };
    const origin = `http://127.0.0.1:${staticServer.address().port}`;
    await send("Page.enable");
    await send("Runtime.enable");

    async function exerciseAccess(kind, viewportWidth, actionSelector, expectedRoute) {
      // Each access surface asserts one share and one revoke against this recorder.
      await evaluate("window.__issue472ShareCalls.length = 0");
      const input = '#app-dialog input[name="read"][value="bob"]';
      const dialogOpen = () => callDocument("function() { return Boolean(this.querySelector('#app-dialog')?.open); }");
      activeStage = `${kind}:${viewportWidth}:find-action`;
      await waitFor(() => hasSelector(actionSelector), `${kind} access control`);
      activeStage = `${kind}:${viewportWidth}:open-dialog`;
      assert.equal(await click(actionSelector), true, `${kind} access control opens`);
      await waitFor(dialogOpen, `${kind} access dialog`);
      activeStage = `${kind}:${viewportWidth}:select-recipient`;
      assert.equal(await click(input), true, `${kind} recipient control is available`);
      activeStage = `${kind}:${viewportWidth}:submit-share`;
      const sharedSubmit = await click("#app-dialog button[type=submit]");
      assert.equal(sharedSubmit, true);
      activeStage = `${kind}:${viewportWidth}:wait-share`;
      await waitFor(async () => !(await dialogOpen()), `${kind} share save`);
      await waitFor(() => evaluate("window.__issue472ShareCalls.length === 1"), `${kind} share request`);
      const sharedCall = await evaluate("window.__issue472ShareCalls[0]");
      assert.equal(sharedCall.route, expectedRoute);
      assert.equal(sharedCall.body.users.bob.read, true, `${kind} share reaches the API`);

      activeStage = `${kind}:${viewportWidth}:reopen-shared`;
      assert.equal(await click(actionSelector), true, `${kind} access control reopens after sharing`);
      await waitFor(dialogOpen, `${kind} shared access dialog`);
      activeStage = `${kind}:${viewportWidth}:verify-shared`;
      assert.equal(await isChecked(input), true,
        `${kind} shared state is shown when reopened`);
      assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true,
        `${kind} dialog fits the ${viewportWidth}px viewport`);
      activeStage = `${kind}:${viewportWidth}:capture-shared`;
      await capture(`shared-${kind}-${viewportWidth}.png`);
      activeStage = `${kind}:${viewportWidth}:unselect-recipient`;
      assert.equal(await click(input), true, `${kind} recipient can be unselected`);
      activeStage = `${kind}:${viewportWidth}:submit-revoke`;
      assert.equal(await click("#app-dialog button[type=submit]"), true);
      activeStage = `${kind}:${viewportWidth}:wait-revoke`;
      await waitFor(async () => !(await dialogOpen()), `${kind} revoke save`);
      await waitFor(() => evaluate("window.__issue472ShareCalls.length === 2"), `${kind} revoke request`);
      const revokedCall = await evaluate("window.__issue472ShareCalls[1]");
      assert.equal(revokedCall.route, expectedRoute);
      assert.equal(Object.hasOwn(revokedCall.body.users, "bob"), false, `${kind} revoke reaches the API`);

      activeStage = `${kind}:${viewportWidth}:reopen-revoked`;
      assert.equal(await click(actionSelector), true, `${kind} access control reopens after revocation`);
      await waitFor(dialogOpen, `${kind} revoked access dialog`);
      activeStage = `${kind}:${viewportWidth}:verify-revoked`;
      assert.equal(await isChecked(input), false,
        `${kind} revoked state is shown when reopened`);
      assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true,
        `${kind} revoked dialog fits the ${viewportWidth}px viewport`);
      activeStage = `${kind}:${viewportWidth}:capture-revoked`;
      await capture(`revoked-${kind}-${viewportWidth}.png`);
      activeStage = `${kind}:${viewportWidth}:close-dialog`;
      assert.equal(await click("#app-dialog [data-dialog-cancel]"), true);
      await waitFor(async () => !(await dialogOpen()), `${kind} dialog close`);
    }

    for (const viewport of [{ width: 1280, mobile: false }, { width: 375, mobile: true }]) {
      activeStage = `navigate:${viewport.width}`;
      await send("Emulation.setDeviceMetricsOverride", {
        width: viewport.width, height: 900, deviceScaleFactor: 1, mobile: viewport.mobile,
        screenWidth: viewport.width, screenHeight: 900,
      });
      await send("Page.navigate", { url: origin });
      activeStage = `ready:${viewport.width}`;
      await waitFor(() => evaluate('Boolean(document.querySelector("link[rel=stylesheet]")?.sheet && document.querySelector("[data-action=\\"file-access\\"]"))'),
        `${viewport.width}px workspace styles`);
      await bindDocument();
      await evaluate("document.fonts.ready.then(() => true)");
      const ownQuarantine = await callDocument(`function() {
        const section = this.querySelector('#quarantine-section');
        return {
          headers: section ? Array.from(section.querySelectorAll('thead th')).map((th) => th.textContent.trim()) : [],
          text: section ? section.textContent.replace(/\\s+/g, ' ').trim() : '',
          expectedSize: window.RootarkUI.formatBytes(2048),
          expectedDate: window.RootarkUI.formatDate('2026-12-31T12:00:00.000Z'),
          fits: this.documentElement.scrollWidth <= window.innerWidth,
        };
      }`);
      assert.deepEqual(ownQuarantine.headers, ["Nome", "Motivo", "Data", "Tamanho"],
        "a regular uploader sees their own held item with name, reason, date and size");
      assert.match(ownQuarantine.text, /bloqueado\.exe/);
      assert.match(ownQuarantine.text, /Extensão bloqueada/);
      assert.doesNotMatch(ownQuarantine.text, /suspicious_extension/);
      assert.ok(ownQuarantine.text.includes(ownQuarantine.expectedSize), "the own quarantine item shows its size");
      assert.ok(ownQuarantine.text.includes(ownQuarantine.expectedDate), "the own quarantine item shows its date");
      assert.equal(ownQuarantine.fits, true, `the workspace quarantine view fits the ${viewport.width}px viewport`);
      await exerciseAccess("file", viewport.width, '[data-action="file-access"]', "/file-access");
      await exerciseAccess("folder", viewport.width, '[data-action="folder-access"][data-id="folder-1"]', "/folders/folder-1/access");
      await exerciseAccess("account", viewport.width, '[data-action="account-access"]', "/account-access");
    }
    assert.deepEqual(pageErrors, [], "the real workspace page has no browser exceptions");
    const screenshots = fs.readdirSync(screenshotDirectory).filter((name) => name.endsWith(".png"));
    assert.equal(screenshots.length, 12, "all shared and revoked dialogs are captured at both viewports");
  } catch (error) {
    t.diagnostic(`ISSUE472_UI_STAGE_V1 ${activeStage}`);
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
