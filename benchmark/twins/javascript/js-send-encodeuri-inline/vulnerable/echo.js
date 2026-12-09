function echo(req, res) {
  const name = req.query.name;
  document.write('<p>Hello ' + name + '</p>'); // zs-expect: CWE-79
}

module.exports = { echo };
