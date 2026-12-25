import { createClient } from "npm:@supabase/supabase-js@2.47.10";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const newPin = () => String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));

async function createAccount(role: string, name: string, phone: string, pin: string, mustChange: boolean) {
  if (!/^[6-9]\d{9}$/.test(phone) || !/^\d{6}$/.test(pin) || !name) throw new Error("Name, phone ya PIN galat hai");
  const { data, error } = await admin.auth.admin.createUser({
    email: `${phone}@royalfitness.app`, password: pin, email_confirm: true,
  });
  if (error) throw new Error(error.message);
  const { error: e2 } = await admin.from("profiles").insert({
    id: data.user.id, role, name, phone, must_change_pin: mustChange,
  });
  if (e2) {
    await admin.auth.admin.deleteUser(data.user.id);
    throw new Error(e2.message);
  }
  return data.user.id;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const b = await req.json();

    if (b.action === "bootstrap_owner") {
      const { count } = await admin.from("profiles").select("id", { count: "exact", head: true }).eq("role", "owner");
      if (count !== 0) throw new Error("Owner pehle se bana hua hai");
      const id = await createAccount("owner", b.owner_name, b.phone, b.pin, false);
      const { error } = await admin.from("gym_settings").upsert({
        id: 1, gym_name: b.gym_name, owner_name: b.owner_name, phone: b.phone, gstin: b.gstin,
        upi: b.upi, address: b.address, map_url: b.map_url, review_url: b.review_url,
      });
      if (error) throw new Error(error.message);
      return reply({ user_id: id });
    }

    // Baaki sab kaam ke liye login zaroori
    const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
    const { data: auth } = await admin.auth.getUser(token);
    if (!auth?.user) return reply({ error: "Login karein" }, 401);
    const { data: me } = await admin.from("profiles").select("role, active").eq("id", auth.user.id).single();
    const owner = me?.active && me.role === "owner";
    const reception = me?.active && me.role === "reception";
    if (!owner && !reception) return reply({ error: "Permission nahi hai" }, 403);

    if (b.action === "create_user") {
      const allowed = owner ? ["member", "reception", "trainer"] : ["member"];
      if (!allowed.includes(b.role)) return reply({ error: "Permission nahi hai" }, 403);
      const pin = b.custom_pin || newPin();
      const id = await createAccount(b.role, b.name, b.phone, pin, !b.custom_pin);
      return reply({ user_id: id, temp_pin: pin });
    }

    if (b.action === "reset_pin") {
      const pin = b.custom_pin || newPin();
      const target = String(b.target_user_id);
      if (!target.includes("-")) {
        // Demo member jiska login abhi bana hi nahi
        const { data: m } = await admin.from("members").select("*").eq("id", target).single();
        if (!m) throw new Error("Member nahi mila");
        if (m.user_id) throw new Error("Page refresh karke dobara try karein");
        const id = await createAccount("member", m.name, m.phone, pin, true);
        await admin.from("members").update({ user_id: id }).eq("id", target);
        return reply({ temp_pin: pin });
      }
      const { data: prof } = await admin.from("profiles").select("role").eq("id", target).single();
      if (!prof || (!owner && prof.role !== "member")) return reply({ error: "Permission nahi hai" }, 403);
      const { error } = await admin.auth.admin.updateUserById(target, { password: pin });
      if (error) throw new Error(error.message);
      await admin.from("profiles").update({ must_change_pin: true }).eq("id", target);
      return reply({ temp_pin: pin });
    }

    if (b.action === "delete_staff") {
      if (!owner || b.target_user_id === auth.user.id) return reply({ error: "Permission nahi hai" }, 403);
      const { error } = await admin.auth.admin.deleteUser(b.target_user_id);
      if (error) throw new Error(error.message);
      return reply({ ok: true });
    }

    return reply({ error: "Unknown action" }, 400);
  } catch (e) {
    return reply({ error: (e as Error).message }, 400);
  }
});
