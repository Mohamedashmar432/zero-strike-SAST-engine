function AccountDAO(db) {
  const accountsCol = db.collection('accounts');
  this.find = (name, callback) => {
    accountsCol.findOne({ name: name }, callback);  // zs-expect: CWE-943
  };
}

module.exports.AccountDAO = AccountDAO;
