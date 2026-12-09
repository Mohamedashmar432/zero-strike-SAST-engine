const ItemDAO = require('./dao');

function Handler(db) {
  const dao = new ItemDAO(db);
  this.show = (req, res) => {
    dao.byId(parseInt(req.query.id, 10), (e, rows) => res.json(rows));
  };
}

module.exports = Handler;
