function echo(req, res) {
  const name = req.query.name;
  document.write('<p>Hello ' + encodeURIComponent(name) + '</p>');
}

module.exports = { echo };
