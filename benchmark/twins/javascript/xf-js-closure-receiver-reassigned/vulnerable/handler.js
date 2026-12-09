const ItemDAO = require('./dao');
const SafeItemDAO = require('./safe_dao');

function Handler(db) {
  let dao = new ItemDAO(db);
  this.show = (req, res) => {
    dao.byId(req.query.id, (e, rows) => res.json(rows));
  };
  dao = new SafeItemDAO(db);
}

module.exports = Handler;
