function showFragment(el) {
  return fetch('/api/banner')
    .then((r) => r.text())
    .then((data) => {
      el.innerHTML = data;
    });
}

module.exports = { showFragment };
