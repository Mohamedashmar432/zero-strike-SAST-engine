function showFragment(el) {
  const fragment = location.hash.slice(1);
  el.innerHTML = fragment; // zs-expect: CWE-79
}

module.exports = { showFragment };
