function AccountDAO(db) {
  const accountsCol = db.collection('accounts');
  this.find = (name, callback) => {
    accountsCol.findOne({ name: name }, callback);
  };
}

module.exports.AccountDAO = AccountDAO;
