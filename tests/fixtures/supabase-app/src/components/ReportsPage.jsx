'use client';
import { useEffect, useState } from 'react';
import { adminClient } from '../lib/adminClient';

export default function ReportsPage() {
  const [rows, setRows] = useState([]);
  useEffect(() => {
    adminClient.from('payments').select('*').then(({ data }) => setRows(data || []));
  }, []);
  return <ul>{rows.map((r) => <li key={r.id}>{r.amount_cents}</li>)}</ul>;
}
