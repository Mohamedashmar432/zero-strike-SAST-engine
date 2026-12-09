const ordersCol = db.collection("orders");

export function lookup(req: any, res: any) {
  const ref = req.query.ref;
  ordersCol.findOne({ ref: ref }, (err: any, doc: any) => { // zs-expect: CWE-943 ZS-TS-058
    res.json(doc);
  });
}
