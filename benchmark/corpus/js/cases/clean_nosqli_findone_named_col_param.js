// A helper parameter on a name-only receiver is not a proven source; Array.find is not a database call
const usersCol = db.collection("accounts");
function byName(name) {
  return usersCol.findOne({ name: name });
}
const rows = [{ id: 1 }];
const hit = rows.find((r) => r.id === req.query.id);
