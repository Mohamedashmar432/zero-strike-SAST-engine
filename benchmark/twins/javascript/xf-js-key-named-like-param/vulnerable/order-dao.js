function OrderDAO(db) {
  const ordersCol = db.collection('orders');
  this.removeFor = (ownerId, callback) => {
    ordersCol.deleteMany({ ownerId: ownerId }, callback);  // zs-expect: CWE-943 ZS-JS-128
  };
}

module.exports = OrderDAO;
