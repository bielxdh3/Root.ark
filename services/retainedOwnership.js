// Account names are the owner identity stored on resources. These keys keep
// granting access after the account is deleted, so the name must not be reused.
const OWNER_KEYS = new Set(["createdBy", "owner", "uploadedBy"]);

function ownsRetainedResource(value, username) {
  if (!value || typeof value !== "object") return false;
  return Object.entries(value).some(([key, child]) =>
    (OWNER_KEYS.has(key) && child === username)
    || (key === "authorizedUsers" && Array.isArray(child) && child.includes(username))
    || ownsRetainedResource(child, username));
}

module.exports = { ownsRetainedResource };
