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
const SCREENSHOT_DIRECTORY = process.env.ROOTARK_ISSUE_472_QUARANTINE_SCREENSHOT_DIR;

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
    <script src="/__issue-472-api.js"></script>
    <script src="/client/rootark-management.js"></script>
  </body>
</html>`;

const workspacePage = `<!doctype html>
<html lang="pt-BR">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="/styles/app.css">
  </head>
  <body data-rootark-view="workspace">
    <div id="app-root"></div>
    <script>window.WebSocket = undefined;</script>
    <script src="/client/rootark-ui.js"></script>
    <script src="/__issue-472-api.js"></script>
    <script src="/client/rootark-workspace.js"></script>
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
  const admin = { username: "root-admin", role: "admin", permissions: { manageUsers: true } };
  const uploader = { username: "alice", role: "user", permissions: { listFiles: true, upload: true } };
  const adminQuarantine = [
    { id: "q-browser", reason: "suspicious_extension", size: 2048, timestamp: "2026-01-01T12:00:00.000Z", originalFilename: "secret-leak.exe", uploader: "alice", folderId: "fa-secret" },
    { id: "q-unknown", reason: "unrecognized_internal_reason", size: 1, timestamp: "2026-01-01T12:01:00.000Z" },
  ];
  const uploaderQuarantine = [
    { id: "q-own", reason: "suspicious_extension", size: 2048, timestamp: "2026-01-01T12:00:00.000Z", originalFilename: "held-file.exe", uploader: "alice", folderId: "folder-private" },
    { id: "q-own-unknown", reason: "unrecognized_internal_reason", size: 1, timestamp: "2026-01-01T12:01:00.000Z", originalFilename: "unknown-reason.bin", uploader: "alice", folderId: "folder-private" },
  ];
  window.__issue472Calls = [];
  window.RootarkApi = {
    query(route, params) { return route + "?" + new URLSearchParams(params).toString(); },
    async get(route) {
      const workspace = document.body.dataset.rootarkView === "workspace";
      if (route === "/auth/me") return workspace ? uploader : admin;
      if (route === "/users") return [admin];
      if (route === "/groups") return [];
      if (route === "/folders") return workspace ? [{ id: "root", name: "Arquivos", isRoot: true, canEdit: true }] : [];
      if (route === "/quarantine" && location.search === "?empty") return [];
      if (route === "/quarantine") return workspace ? uploaderQuarantine : adminQuarantine;
      if (route === "/admin/sync-recovery") {
        return { ...defaults, defaults: { ...defaults }, minimums: { ...minimums } };
      }
      return [];
    },
    async put() { return {}; },
    async post() { return {}; },
    async delete(route) {
      window.__issue472Calls.push(route);
      return { message: "Arquivo removido da quarentena" };
    },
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

test("real Edge verifies issue #472 quarantine views at 1280 and 375 px", {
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
    if (url.pathname === "/workspace") {
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(workspacePage);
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
    };
    response.writeHead(200, { "content-type": contentTypes[path.extname(filePath).toLowerCase()] || "application/octet-stream" });
    response.end(contents);
  });
  await new Promise((resolve) => staticServer.listen(0, "127.0.0.1", resolve));

  const profileRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-472-quarantine-edge-"));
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
    const evaluate = async (expression) => {
      const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (result.exceptionDetails) throw new Error("Issue #472 browser interaction failed");
      return result.result?.value;
    };
    const capture = async (name) => {
      const image = await send("Page.captureScreenshot", { format: "png", fromSurface: true, captureBeyondViewport: false });
      fs.writeFileSync(path.join(screenshotDirectory, name), Buffer.from(image.data, "base64"));
    };
    const origin = `http://127.0.0.1:${staticServer.address().port}`;
    await send("Page.enable");
    await send("Runtime.enable");

    for (const viewport of [{ width: 1280, mobile: false }, { width: 375, mobile: true }]) {
      await send("Emulation.setDeviceMetricsOverride", {
        width: viewport.width, height: 900, deviceScaleFactor: 1, mobile: viewport.mobile,
        screenWidth: viewport.width, screenHeight: 900,
      });
      await send("Page.navigate", { url: origin });
      await waitFor(() => evaluate('Boolean(document.querySelector("link[rel=stylesheet]")?.sheet && document.querySelector("#quarantine-body tr td[data-label=Motivo]"))'),
        `${viewport.width}px admin quarantine row`);
      await bindDocument();
      await evaluate("window.__issue472Calls = []; document.fonts.ready.then(() => true)");
      assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true,
        `admin quarantine screen fits the ${viewport.width}px viewport`);

      const state = await callDocument(`function() {
        const section = this.querySelector('#quarantine-title')?.closest('section');
        const rows = Array.from(this.querySelectorAll('#quarantine-body tr'));
        const visible = (element) => element.getClientRects().length > 0 && !element.hidden;
        const labels = (row) => Array.from(row.querySelectorAll('td[data-label]')).map((cell) => cell.dataset.label);
        const visibleLabels = (row) => Array.from(row.querySelectorAll('td[data-label]')).filter((cell) => {
          const pseudo = getComputedStyle(cell, '::before');
          return pseudo.display !== 'none' && pseudo.content !== 'none' && pseudo.content !== 'normal';
        }).map((cell) => cell.dataset.label);
        return {
          headers: section ? Array.from(section.querySelectorAll('thead th')).map((th) => th.textContent.trim()) : [],
          rows: rows.map((row) => row.textContent.replace(/\\s+/g, ' ').trim()),
          reasons: rows.map((row) => row.querySelector('td')?.textContent.trim() || ''),
          rowLabels: rows.map(labels),
          mobileLabels: window.innerWidth <= 620 ? rows.map(visibleLabels) : null,
          adminText: this.querySelector('#admin-view')?.textContent || '',
          headingParagraphs: this.querySelectorAll('#admin-view .section-heading p').length,
          visibleParagraphs: Array.from(this.querySelectorAll('#admin-view p')).filter(visible)
            .map((paragraph) => paragraph.textContent.trim()).filter(Boolean),
          fieldsetBorder: getComputedStyle(this.querySelector('.permission-fieldset')).borderTopWidth,
          tableWrapBorder: section ? getComputedStyle(section.querySelector('.table-wrap')).borderTopWidth : null,
          membersLabel: this.querySelector('label[for="new-group-members"]')?.textContent.trim() || '',
        };
      }`);
      assert.equal(state.membersLabel, "Membros (separados por vírgula)", "members field states the required format");
      assert.deepEqual(state.headers, ["Motivo", "Data", "Tamanho", "Ações"],
        "quarantine headers carry no uploader or filename column");
      assert.equal(state.rows.length, 2);
      assert.deepEqual(state.reasons, ["Extensão bloqueada", ""], "known reason is translated and unknown code is blank");
      assert.deepEqual(state.rowLabels, [["Motivo", "Data", "Tamanho"], ["Data", "Tamanho"]],
        "only populated quarantine values carry mobile labels");
      if (viewport.mobile) {
        assert.deepEqual(state.mobileLabels, [["Motivo", "Data", "Tamanho"], ["Data", "Tamanho"]],
          "reason, date, and size labels are visible at 375px without an orphaned empty-reason label");
      } else {
        assert.equal(state.mobileLabels, null);
      }
      assert.match(state.rows[0], /Extensão bloqueada.*Excluir$/);
      assert.doesNotMatch(state.rows.join(" "), /Em quarentena/, "rows do not repeat the section title as a status");
      assert.doesNotMatch(state.rows.join(" "), /suspicious_extension|unrecognized_internal_reason/);
      assert.doesNotMatch(state.rows[0], /secret-leak|alice|fa-secret/);
      assert.doesNotMatch(state.adminText, /secret-leak|alice|fa-secret/);
      assert.doesNotMatch(state.adminText,
        /Cadastre uma conta|Revise permissões|Grupos podem conceder|Separe os nomes|Itens isolados|Sem contas selecionadas|Selecione uma pasta|Selecione um arquivo|Nenhuma pasta disponível|Nenhum arquivo disponível|Carregando pastas|Carregando arquivos|Carregando permissões|Nenhuma conta elegível/,
        "administrator screen has no filler guidance or normal-status text");
      assert.equal(state.headingParagraphs, 0, "administrator section headings have no subtitle paragraph");
      assert.deepEqual(state.visibleParagraphs, [], "administrator screen shows no filler paragraph");
      assert.equal(state.fieldsetBorder, "0px", "permission fieldset adds no nested panel border");
      assert.equal(state.tableWrapBorder, "0px", "administrator tables add no nested border inside panels");

      await callDocument("function() { this.querySelector('#quarantine-title')?.closest('section')?.scrollIntoView({ block: 'start' }); }");
      await capture(`admin-quarantine-${viewport.width}.png`);

      assert.equal(await callDocument(`function() { const button = this.querySelector('[data-action="delete-quarantine"]'); if (!button) return false; button.click(); return true; }`), true);
      await waitFor(() => evaluate('document.querySelector("#app-dialog")?.open === true'), `${viewport.width}px delete quarantine dialog`);
      const dialog = await callDocument(`function() {
        const element = this.querySelector('#app-dialog');
        return {
          text: element?.textContent.replace(/\\s+/g, ' ').trim() || '',
          fits: this.documentElement.scrollWidth <= window.innerWidth,
        };
      }`);
      assert.match(dialog.text, /Excluir o item da quarentena\?/);
      assert.match(dialog.text, /O item será removido permanentemente\./);
      assert.doesNotMatch(dialog.text, /secret-leak|alice|fa-secret|Arquivo sem nome/);
      assert.equal(dialog.fits, true, `delete dialog fits the ${viewport.width}px viewport`);
      await capture(`admin-quarantine-dialog-${viewport.width}.png`);

      assert.equal(await callDocument("function() { const button = this.querySelector('#app-dialog button[type=submit]'); if (!button) return false; button.click(); return true; }"), true);
      await waitFor(() => evaluate('window.__issue472Calls.includes("/quarantine/q-browser")'), `${viewport.width}px delete quarantine request`);
      await waitFor(() => evaluate('document.querySelector("#app-dialog")?.open === false'), "delete dialog close");

      await send("Page.navigate", { url: `${origin}/?empty` });
      await waitFor(() => evaluate('Boolean(document.querySelector("link[rel=stylesheet]")?.sheet && document.querySelector("#quarantine-body td.empty-inline"))'),
        `${viewport.width}px empty admin quarantine`);
      await bindDocument();
      const empty = await callDocument(`function() {
        const cell = this.querySelector('#quarantine-body td');
        return {
          colSpan: cell.colSpan,
          justify: getComputedStyle(cell).justifyContent,
          labelDisplay: window.innerWidth <= 620 ? getComputedStyle(cell, '::before').display : null,
        };
      }`);
      assert.equal(empty.colSpan, 4, "the state row spans the four quarantine columns");
      if (viewport.mobile) {
        assert.match(empty.justify, /^(flex|flow)-start$/, "the empty message is not pushed to the right");
        assert.equal(empty.labelDisplay, "none", "the empty message has no phantom label box");
      }
    }
    for (const viewport of [{ width: 1280, mobile: false }, { width: 375, mobile: true }]) {
      await send("Emulation.setDeviceMetricsOverride", {
        width: viewport.width, height: 1200, deviceScaleFactor: 1, mobile: viewport.mobile,
        screenWidth: viewport.width, screenHeight: 1200,
      });
      await send("Page.navigate", { url: `${origin}/workspace` });
      await waitFor(() => evaluate('Boolean(document.querySelector("#quarantine-section tbody tr td[data-label=Motivo]"))'),
        `${viewport.width}px uploader quarantine section`);
      await bindDocument();
      await evaluate("document.fonts.ready.then(() => true)");
      await callDocument("function() { this.querySelector('#quarantine-section')?.scrollIntoView({ block: 'start' }); }");
      await waitFor(() => evaluate('(() => { const rect = document.querySelector("#quarantine-section")?.getBoundingClientRect(); return Boolean(rect && rect.top >= 0 && rect.bottom <= window.innerHeight); })()'),
        `${viewport.width}px full uploader quarantine capture`);
      const state = await callDocument(`function() {
        const section = this.querySelector('#quarantine-section');
        const rect = section?.getBoundingClientRect();
        const rows = section ? Array.from(section.querySelectorAll('tbody tr')) : [];
        const visibleLabels = (row) => Array.from(row.querySelectorAll('td[data-label]')).filter((cell) => {
          const pseudo = getComputedStyle(cell, '::before');
          return pseudo.display !== 'none' && pseudo.content !== 'none' && pseudo.content !== 'normal';
        }).map((cell) => cell.dataset.label);
        return {
          headers: section ? Array.from(section.querySelectorAll('thead th')).map((th) => th.textContent.trim()) : [],
          reasons: section ? Array.from(section.querySelectorAll('tbody td[data-label="Motivo"]')).map((cell) => cell.textContent.trim()) : [],
          names: section ? Array.from(section.querySelectorAll('tbody td[data-label="Nome"]')).map((cell) => cell.textContent.trim()) : [],
          rowLabels: rows.map((row) => Array.from(row.querySelectorAll('td[data-label]')).map((cell) => cell.dataset.label)),
          mobileLabels: window.innerWidth <= 620 ? rows.map(visibleLabels) : null,
          eyebrow: section?.querySelector('.eyebrow')?.textContent.trim() || '',
          emptyReasonLabel: rows[1]?.cells[1]?.getAttribute('data-label') ?? null,
          fullyVisible: Boolean(rect && rect.top >= 0 && rect.bottom <= window.innerHeight),
          dialogOpen: Boolean(this.querySelector('dialog[open]')),
          fits: this.documentElement.scrollWidth <= window.innerWidth,
        };
      }`);
      assert.deepEqual(state.headers, ["Nome", "Motivo", "Data", "Tamanho"]);
      assert.deepEqual(state.reasons, ["Extensão bloqueada"], "unknown reason code is omitted from the uploader view");
      assert.deepEqual(state.names, ["held-file.exe", "unknown-reason.bin"]);
      assert.deepEqual(state.rowLabels, [["Nome", "Motivo", "Data", "Tamanho"], ["Nome", "Data", "Tamanho"]],
        "the workspace only labels populated values");
      assert.equal(state.eyebrow, "", "the section title appears without a redundant overline");
      assert.equal(state.emptyReasonLabel, null, "an unknown reason does not leave a mobile label without a value");
      if (viewport.mobile) {
        assert.deepEqual(state.mobileLabels, [["Motivo", "Data", "Tamanho"], ["Data", "Tamanho"]],
          "reason, date, and size labels are visible at 375px without an orphaned empty-reason label");
      } else {
        assert.equal(state.mobileLabels, null);
      }
      assert.equal(state.fullyVisible, true, `uploader quarantine section is fully visible at ${viewport.width}px`);
      assert.equal(state.dialogOpen, false, `uploader quarantine capture has no dialog at ${viewport.width}px`);
      assert.equal(state.fits, true, `uploader quarantine section fits the ${viewport.width}px viewport`);
      await capture(`workspace-quarantine-${viewport.width}.png`);
    }
    assert.deepEqual(pageErrors, [], "the real admin and uploader pages have no browser exceptions");
    const screenshots = fs.readdirSync(screenshotDirectory).filter((name) => name.endsWith(".png"));
    assert.equal(screenshots.length, 6, "desktop and 375px admin, dialog, and uploader quarantine sections are captured");
  } catch (error) {
    t.diagnostic("ISSUE472_ADMIN_QUARANTINE_UI_STAGE_V1 failed");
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
