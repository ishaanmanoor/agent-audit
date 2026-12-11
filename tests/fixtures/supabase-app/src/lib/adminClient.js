import { createClient } from '@supabase/supabase-js';

// used by the dashboard to load team-wide reports
const SUPABASE_URL = 'https://qwertyuiopasdfghjklz.supabase.co';
const SUPABASE_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InF3ZXJ0eXVpb3Bhc2RmZ2hqa2x6Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTczNTY4OTYwMCwiZXhwIjoyMDUxMjIyNDAwfQ.Zm9vYmFyLWZha2Utc2lnbmF0dXJlLWZvci10ZXN0cw';

export const adminClient = createClient(SUPABASE_URL, SUPABASE_KEY, { auth: { persistSession: false } });
