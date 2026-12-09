const Route = { START: { hash: '#/lesson/intro' }, NONE: { hash: '#/none' } };

function parse(hash) {
  return hash.replace(/^#/, '');
}

function current() {
  return parse(window.location.hash);
}

function start() {
  if (!current()) {
    window.location.replace(Route.START.hash);
  }
}

module.exports = { start };
