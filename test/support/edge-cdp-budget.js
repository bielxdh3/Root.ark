"use strict";

// One shared deadline for every browser wait in a real Edge fixture. Each wait
// is capped by its own limit and by the time left in the shared budget, and
// stops when the test is aborted, so the fixture always reaches its cleanup
// before the node:test timeout.
function createCdpBudget({ totalMs, signal, timeoutError = "EDGE_CDP_TIMEOUT" }) {
  const deadline = Date.now() + totalMs;
  const remaining = (ms = Infinity) => Math.max(0, Math.min(ms, deadline - Date.now()));
  const bounded = (promise, ms) => {
    let timer;
    let onAbort;
    const stop = new Promise((_, reject) => {
      onAbort = () => reject(Error(`${timeoutError}:aborted`));
      if (signal?.aborted) return onAbort();
      signal?.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => reject(Error(timeoutError)), remaining(ms));
    });
    return Promise.race([promise, stop]).finally(() => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    });
  };
  // Polls fn until it returns a truthy value. Each poll is bounded by the
  // wait's own end, so a slow last poll cannot run past it.
  const waitFor = async (fn, ms) => {
    if (!Number.isFinite(ms) || ms < 0) throw TypeError("EDGE_CDP_WAIT_TIMEOUT_REQUIRED");
    const end = Date.now() + remaining(ms);
    while (Date.now() < end) {
      const found = await bounded(Promise.resolve().then(fn), end - Date.now());
      if (found) return found;
      await bounded(new Promise((resolve) => setTimeout(resolve, 80)), end - Date.now());
    }
    throw Error(timeoutError);
  };
  return { remaining, bounded, waitFor };
}

module.exports = { createCdpBudget };
