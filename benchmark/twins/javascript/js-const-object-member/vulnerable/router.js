const Route = { START: { hash: '#/lesson/intro' } };

function parse(hash) {
  return hash.replace(/^#/, '');
}

function current() {
  return parse(window.location.hash);
}

function start() {
  // The "constant" is overwritten from the address bar before it is used.
  Route.START.hash = window.location.search.slice(1);
  window.location.replace(Route.START.hash); // zs-expect: CWE-601 ZS-JS-051
}

module.exports = { start };
