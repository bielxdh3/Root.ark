// Account names are the owner identity stored on resources. These keys keep
// granting access after the account is deleted, so the name must not be reused.
const OWNER_KEYS = new Set(["createdBy", "owner", "uploadedBy"]);

const isRecord = (value) => Boolean(value) && typeof value === "object" && !Array.isArray(value);

// Every store is a map of records, except folders, which is a list of them.
// Any other shape says nothing about ownership, so it must not read as "no owners".
function assertStoreShape(store, { list = false } = {}) {
  const valid = list ? Array.isArray(store) : isRecord(store);
  if (!valid || !Object.values(store).every(isRecord)) throw new Error("Ownership store has an invalid shape");
  return store;
}

function ownsRetainedResource(value, username) {
  if (!value || typeof value !== "object") return false;
  return Object.entries(value).some(([key, child]) => {
    // Grant maps are keyed by account name and record no ownership.
    if (key === "users") return false;
    if (OWNER_KEYS.has(key)) {
      if (child !== null && typeof child !== "string") throw new Error("Ownership field has an invalid type");
      return child === username;
    }
    if (key === "authorizedUsers") {
      if (child !== null && !Array.isArray(child)) throw new Error("Authorized users field has an invalid type");
      return Boolean(child?.includes(username));
    }
    return ownsRetainedResource(child, username);
  });
}

module.exports = { assertStoreShape, ownsRetainedResource };
