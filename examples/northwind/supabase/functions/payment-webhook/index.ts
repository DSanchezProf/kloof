// verify_jwt=false AND no signature verification → spoofable webhook (EF-8 fail)
Deno.serve(async (req) => {
  const evt = await req.json()
  // processes payment events with no signature check
  return new Response(JSON.stringify({ received: evt.type }))
})
