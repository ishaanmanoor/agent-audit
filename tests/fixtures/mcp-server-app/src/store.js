const notes = new Map();

export function listNotes(ownerId) {
  return [...notes.values()].filter((n) => n.ownerId === ownerId);
}

export function getNote(id) {
  return notes.get(id) || null;
}

export function deleteNotesFor(ownerId) {
  for (const [id, n] of notes) if (n.ownerId === ownerId) notes.delete(id);
}

export function allNotes() {
  return [...notes.values()];
}
