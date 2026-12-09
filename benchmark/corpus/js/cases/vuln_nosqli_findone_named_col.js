// ZS-JS-060: findOne on a name-only collection receiver with a real request source
const usersCol = db.collection("accounts");
const name = req.query.name;
usersCol.findOne({ name: name });
