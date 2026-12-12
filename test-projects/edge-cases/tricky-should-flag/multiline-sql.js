const db = require('./db');

async function report(req) {
  const query =
    'SELECT o.id, o.total ' +
    'FROM orders o ' +
    "WHERE o.status = '" + req.query.status + "'";
  return db.query(query);
}

module.exports = { report };
