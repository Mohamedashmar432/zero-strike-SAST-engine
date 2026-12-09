function SafeItemDAO(db) {
  this.byId = (id, cb) => {
    db.query("SELECT * FROM items WHERE id = ?", [id], cb);
  };
}

module.exports = SafeItemDAO;
