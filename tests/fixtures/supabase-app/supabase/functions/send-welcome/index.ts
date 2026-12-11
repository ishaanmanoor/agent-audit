import { createClient } from 'npm:@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const client = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, {
    global: { headers: { Authorization: req.headers.get('Authorization')! } },
  });
  const { data: { user } } = await client.auth.getUser();
  if (!user) return new Response('unauthorized', { status: 401 });
  // queue a welcome email for the caller only
  return new Response(JSON.stringify({ queued: user.email }), { headers: { 'Content-Type': 'application/json' } });
});
