const ordersCol = db.collection("orders");

export function lookup(req: any, res: any) {
  const ref = parseInt(req.query.ref, 10);
  ordersCol.findOne({ ref: ref }, (err: any, doc: any) => {
    res.json(doc);
  });
}

export function plain(req: any, res: any) {
  const items: Array<{ ref: string }> = [{ ref: "a" }];
  res.json(items.find((x) => x.ref === req.query.ref));
}

export function byRef(ref: string, cb: any) {
  ordersCol.findOne({ ref: ref }, cb);
}
