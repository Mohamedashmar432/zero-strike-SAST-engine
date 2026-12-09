// ZS-JS-128: deleteOne on a name-only collection receiver with a real request source
const ordersCol = db.collection("orders");
ordersCol.deleteOne({ ref: req.query.ref });
