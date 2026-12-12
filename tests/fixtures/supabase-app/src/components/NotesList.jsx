'use client';
import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabaseClient';

export default function NotesList() {
  const [notes, setNotes] = useState([]);
  useEffect(() => {
    supabase.from('notes').select('id, title').then(({ data }) => setNotes(data || []));
  }, []);
  return <ul>{notes.map((n) => <li key={n.id}>{n.title}</li>)}</ul>;
}
