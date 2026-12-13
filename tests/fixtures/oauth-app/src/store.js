const rows = new Map();

function createStore(name) {
  if (!rows.has(name)) rows.set(name, []);
  const table = rows.get(name);
  const matches = (row, q) => Object.entries(q).every(([k, v]) => row[k] === v);
  return {
    async findOne(q) {
      return table.find((r) => matches(r, q)) || null;
    },
    async find(q) {
      return table.filter((r) => matches(r, q));
    },
    async insert(row) {
      const saved = { id: String(table.length + 1), ...row };
      table.push(saved);
      return saved;
    },
  };
}

module.exports = { createStore };
