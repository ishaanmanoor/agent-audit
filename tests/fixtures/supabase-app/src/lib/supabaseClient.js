import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = 'https://qwertyuiopasdfghjklz.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InF3ZXJ0eXVpb3Bhc2RmZ2hqa2x6Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3MzU2ODk2MDAsImV4cCI6MjA1MTIyMjQwMH0.YW5vbi1mYWtlLXNpZ25hdHVyZS1mb3ItdGVzdHMx';

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
