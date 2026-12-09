const AccountDAO = require('./account-dao').AccountDAO;

function Handler(db) {
  const accountDAO = new AccountDAO(db);
  this.lookup = (req, res) => {
    const name = req.body.name;
    accountDAO.find(name, (err, doc) => res.json(doc));
  };
}

module.exports = Handler;
