// Account names are the owner identity stored on resources. These keys keep
// granting access after the account is deleted, so the name must not be reused.
const OWNER_KEYS = new Set(["createdBy", "owner", "uploadedBy", "uploader"]);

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
    // A stale direct ACL still resolves by name after an account is recreated.
    if (key === "users") {
      return child && typeof child === "object" && Object.entries(child).some(([candidate, access]) =>
        candidate.trim() === username && Boolean(access?.read || access?.edit));
    }
    if (key === "allowedUsers") {
      const allowedUsers = Array.isArray(child) ? child : typeof child === "string" ? child.split(",") : [];
      return allowedUsers.some((candidate) => String(candidate).trim() === username);
    }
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

// Sync content is keyed and served by account name, so it passes to whoever holds the name.
function ownsRetainedSyncContent(users, username) {
  if (!Object.hasOwn(users, username)) return false;
  const account = users[username];
  if (!isRecord(account)) throw new Error("Sync account has an invalid shape");
  return ["objects", "versions"].some((key) => {
    const content = Object.hasOwn(account, key) ? account[key] : {};
    if (!isRecord(content)) throw new Error("Sync content has an invalid shape");
    return Object.keys(content).length > 0;
  });
}

module.exports = { assertStoreShape, ownsRetainedResource, ownsRetainedSyncContent };
