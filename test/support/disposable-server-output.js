"use strict";

// Keeps a bounded tail of a disposable child server's output for test
// failure messages. Fixture secrets and private paths are replaced before the
// text can reach a test report.
function createRedactedOutputTail({ secrets = [], maxChars = 2000 } = {}) {
  // Stack traces and inspected values print strings with escaped backslashes,
  // so each secret is also matched in its JSON-escaped form.
  const needles = [...new Set(secrets.filter((value) => typeof value === "string" && value.length > 0)
    .flatMap((value) => [value, JSON.stringify(value).slice(1, -1)]))]
    .sort((a, b) => b.length - a.length);
  let tail = "";
  return {
    push(chunk) {
      tail = (tail + String(chunk)).slice(-maxChars * 2);
    },
    text() {
      let output = tail;
      for (const needle of needles) output = output.split(needle).join("[redacted]");
      return output.slice(-maxChars);
    },
  };
}

function describeChildExit(child, outputTail) {
  const status = `exitCode=${child.exitCode} signal=${child.signalCode}`;
  const output = outputTail.text().trim();
  return output ? `${status}\n--- server output (redacted tail) ---\n${output}` : status;
}

module.exports = { createRedactedOutputTail, describeChildExit };
