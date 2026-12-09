const usersCol = db.collection("accounts");

function login(req, res) {
  const name = req.body.userName;
  usersCol.findOne({ userName: name }, (err, doc) => { // zs-expect: CWE-943 ZS-JS-060
    res.json(doc);
  });
}

function removeAccount(req, res) {
  usersCol.deleteOne({ userName: req.query.userName }); // zs-expect: CWE-943 ZS-JS-128
  res.sendStatus(204);
}

module.exports = { login, removeAccount };
