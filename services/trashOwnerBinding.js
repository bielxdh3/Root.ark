// An account owns what it deleted. A name recreated later is another account.
function isTrashOwner(user, item, accountStart) {
  return typeof user?.username === "string" && user.username.length > 0
    && user.username === item.deletedBy
    && !(item.deletedAt < accountStart);
}

module.exports = { isTrashOwner };
