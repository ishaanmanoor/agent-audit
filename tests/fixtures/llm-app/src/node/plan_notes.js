const notes = new Map();

function key(userId, question) {
  return JSON.stringify([userId, question]);
}

function recall(userId, question) {
  return notes.get(key(userId, question));
}

function remember(userId, question, answer) {
  notes.set(key(userId, question), answer);
}

module.exports = { recall, remember };
