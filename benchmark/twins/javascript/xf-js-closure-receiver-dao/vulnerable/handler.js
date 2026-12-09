const ItemDAO = require('./dao');

function Handler(db) {
  const dao = new ItemDAO(db);
  this.show = (req, res) => {
    dao.byId(req.query.id, (e, rows) => res.json(rows));
  };
}

module.exports = Handler;
