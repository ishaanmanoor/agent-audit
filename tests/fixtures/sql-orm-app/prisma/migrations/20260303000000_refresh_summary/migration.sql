CREATE FUNCTION public.refresh_summary() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
