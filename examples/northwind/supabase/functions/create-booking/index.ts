import { createClient } from 'npm:@supabase/supabase-js@2'
// verify_jwt=false AND no in-function auth check → open endpoint (EF-5 / EF-8 fail)
Deno.serve(async (req) => {
  const body = await req.json()
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
  await admin.from('bookings').insert({ guest_id: body.guest_id, property_id: body.property_id, total: body.total })
  return new Response('ok')
})
