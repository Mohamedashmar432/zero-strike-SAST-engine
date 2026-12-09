const Dao = require('./dao');

class Service {
  constructor() {
    this.dao = new Dao();
  }

  get(cmd) {
    return this.dao.run(cmd);
  }
}

module.exports = Service;
