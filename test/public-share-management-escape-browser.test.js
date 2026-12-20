"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

let chromium;
try { ({ chromium } = require("playwright")); } catch {}
const browserExecutablePath = process.env.PLAYWRIGHT_EXECUTABLE_PATH || (chromium && chromium.executablePath());
const browserAvailable = Boolean(chromium && browserExecutablePath && fs.existsSync(browserExecutablePath));

const UI = path.join(__dirname, "..", "public", "client", "rootark-ui.js");
const WORKSPACE = path.join(__dirname, "..", "public", "client", "rootark-workspace.js");

test("Escape cancels public-share revocation after selecting a link", { skip: !browserAvailable, timeout: 30_000 }, async (t) => {
  const browser = await chromium.launch({ headless: true, executablePath: browserExecutablePath });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await page.setContent('<!doctype html><html lang="pt-BR"><body><div id="app-root"></div></body></html>');
  await page.evaluate(() => {
    window.WebSocket = undefined;
    window.__shareDeleteRequests = [];
    window.__shareManagementGets = 0;
    const shares = [{
      id: "a".repeat(64),
      fileName: "report.txt",
      expiresAt: "2026-12-31T00:00:00.000Z",
      views: 0,
      maxViews: 0,
      downloads: 0,
      maxDownloads: 0,
      passwordProtected: false,
    }];
    window.RootarkApi = {
      query: (route, params) => route + "?" + new URLSearchParams(params).toString(),
      async get(route) {
        const pathname = String(route).split("?", 1)[0];
        if (pathname === "/auth/me") return { username: "share-owner", role: "user", permissions: { listFiles: true } };
        if (pathname === "/folders") return [{ id: "root", name: "Root", isRoot: true, canEdit: true }];
        if (pathname === "/share/manage") {
          window.__shareManagementGets += 1;
          return { shares: window.__shareManagementGets === 1 ? shares : [] };
        }
        return [];
      },
      async post() { return {}; },
      async delete(route) {
        window.__shareDeleteRequests.push(route);
        return {};
      },
    };
  });

  await page.addScriptTag({ path: UI });
  await page.addScriptTag({ path: WORKSPACE });
  await page.locator('[data-action="manage-public-shares"]').waitFor();
  await page.locator('[data-action="manage-public-shares"]').click();
  await page.locator("#app-dialog input[name=shareId]").check();
  await page.locator("#app-dialog button[type=submit]").click();
  await page.locator("#app-dialog h2").filter({ hasText: "Revogar link público?" }).waitFor();

  await page.keyboard.press("Escape");
  await page.locator("#app-dialog form").waitFor({ state: "detached" });
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0)));

  assert.deepEqual(await page.evaluate(() => window.__shareDeleteRequests), [],
    "canceling the revocation dialog must not issue DELETE");
  assert.deepEqual(pageErrors, [], "the browser flow must complete without page errors");
});
