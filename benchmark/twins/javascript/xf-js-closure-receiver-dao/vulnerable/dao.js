function ItemDAO(db) {
  this.byId = (id, cb) => {
    db.query("SELECT * FROM items WHERE id = " + id, cb);  // zs-expect: CWE-89
  };
}

module.exports = ItemDAO;
