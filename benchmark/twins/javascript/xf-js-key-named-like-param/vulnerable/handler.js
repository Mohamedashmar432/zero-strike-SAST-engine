const OrderDAO = require('./order-dao');

function Handler(db) {
  const dao = new OrderDAO(db);
  this.remove = (req, res) => {
    dao.removeFor(req.params.ownerId, (err) => res.json({ ok: !err }));
  };
}

module.exports = Handler;
