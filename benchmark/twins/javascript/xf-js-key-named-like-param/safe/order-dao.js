function OrderDAO(db) {
  const ordersCol = db.collection('orders');
  this.removeFor = (ownerId, callback) => {
    const parsedOwnerId = parseInt(ownerId, 10);
    ordersCol.deleteMany({ ownerId: parsedOwnerId }, callback);
  };
}

module.exports = OrderDAO;
