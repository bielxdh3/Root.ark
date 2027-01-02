"use strict";

// Issue #472: the sharing screens must send and describe the access that really applies.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const read = (name) => fs.readFileSync(path.resolve(__dirname, "..", "public", "client", name), "utf8");

test("issue #472: the administration screen shows and sends a file's groups", () => {
  const source = read("rootark-management.js");
  assert.match(source, /data-access-group=/, "groups with access are listed");
  assert.match(source, /api\.put\("\/file-access", \{[^}]*\bgroupIds\b/, "saving sends the selection, so unchecked groups lose access");
});

test("issue #472: the sharing dialog and folder cards describe the private default", () => {
  const source = read("rootark-workspace.js");
  assert.doesNotMatch(source, /A pasta continua controlando quem pode ver o arquivo/);
  assert.match(source, /A raiz não é compartilhada/);
  assert.match(source, /folder\.shared \? 'Pasta compartilhada' : 'Pasta privada'/);
  assert.match(source, /Administradores e gerentes n\u00e3o recebem acesso, mesmo quando pertencem a um grupo selecionado/);
});

test("issue #472: only an account that may change a folder's sharing is offered its access control", () => {
  const source = read("rootark-workspace.js");
  assert.match(source, /\(folder\.canManageAccess \? actionButton\("folder-access"/);
});

test("issue #472: approver UI renders opaque pending items without filenames or previews", () => {
  const source = read("rootark-workspace.js");
  assert.match(source, /const label = canSeeName \? file\.name : "Envio privado"/);
  assert.match(source, /canSeeName && !recoveryRequired && !isEncrypted\(file\)/);
  assert.match(source, /\/pending\/" \+ encodeURIComponent\(approvalId\)/);
});

test("issue #472: a quarantined upload rejection tells the uploader the item is held", () => {
  const source = read("rootark-workspace.js");
  assert.match(source, /error\.payload\s*&&\s*error\.payload\.quarantine/);
  assert.match(source, /O arquivo foi mantido em quarentena\./);
  assert.match(source, /O arquivo retido não precisa ser reenviado\./);
  assert.match(source, /selecione somente os arquivos ainda não processados que não aparecem na lista/);
});

test("issue #472: the members field states the required comma-separated format", () => {
  const source = read("rootark-management.js");
  assert.match(source, /<label for="new-group-members">Membros \(separados por vírgula\)<\/label>/);
  assert.doesNotMatch(source, /Separe os nomes/);
});

test("issue #472: bulk trash copy states that only accessible items are deleted", () => {
  const source = read("rootark-workspace.js");
  assert.match(source, /Todos os itens da lixeira que voc\\u00ea pode acessar ser\\u00e3o exclu\\u00eddos permanentemente/);
  assert.match(source, /Itens acess\\u00edveis exclu\\u00eddos permanentemente/);
});
