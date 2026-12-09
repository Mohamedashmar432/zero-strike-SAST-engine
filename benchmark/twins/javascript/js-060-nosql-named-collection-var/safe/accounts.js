const usersCol = db.collection("accounts");

function login(req, res) {
  const id = parseInt(req.query.id, 10);
  usersCol.findOne({ _id: id }, (err, doc) => {
    res.json(doc);
  });
}

function admin(res) {
  usersCol.findOne({ userName: "admin" }, (err, doc) => {
    res.json(doc);
  });
}

function removeAccount(req, res) {
  usersCol.deleteOne({ _id: Number(req.query.id) });
  res.sendStatus(204);
}

// Array.prototype.find on a plain array: not a database call
function pick(req, res) {
  const items = [{ id: 1 }, { id: 2 }];
  const hit = items.find((x) => x.id === req.query.id);
  const col = items.findIndex((x) => x.id === req.query.id);
  res.json({ hit, col });
}

module.exports = { login, admin, removeAccount, pick };

// A bare helper parameter is not a proven request source: a name-only receiver stays quiet
function byName(userName, callback) {
  usersCol.findOne({ userName: userName }, callback);
}
module.exports.byName = byName;
