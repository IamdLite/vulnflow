const db = require('../lib/db');
function create(req, res) {
  const name = req.body.name;
  lookup(name, res);
}
function lookup(who, res) {
  db.query("SELECT * FROM users WHERE name = '" + who + "'", (e, rows) => res.json(rows));
  db.query("SELECT * FROM users WHERE name = ?", [who]);
}
module.exports = { create };
