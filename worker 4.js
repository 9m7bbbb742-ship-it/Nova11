// Nova11 — Worker: API publique + API admin + sécurité (D1)
// Secrets requis : ADMIN_PASSWORD, SESSION_SECRET   |   Binding D1 : DB
const FREE_SHIP = 7500, SHIP = 799; // en cents
const enc = new TextEncoder();
const J = (d, s = 200, h = {}) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...h } });
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function hmac(secret, data) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(await crypto.subtle.sign('HMAC', k, enc.encode(data)));
}
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
const clean = (s, n = 200) => String(s ?? '').trim().slice(0, n);
const log = (env, action, detail) => env.DB.prepare('INSERT INTO audit_log(action,detail) VALUES(?,?)').bind(action, clean(detail, 500)).run();

async function isAdmin(req, env) {
  const m = (req.headers.get('cookie') || '').match(/nova_admin=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = m[1].split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return same(sig, await hmac(env.SESSION_SECRET, exp));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname, M = req.method;
    if (!p.startsWith('/api/')) return env.ASSETS.fetch(req);
    try {
      // ---------- PUBLIC ----------
      if (p === '/api/products' && M === 'GET') {
        const { results } = await env.DB.prepare('SELECT id,name,category,price_cents,old_price_cents,stock,image_url,description,rating FROM products WHERE active=1 ORDER BY id DESC').all();
        return J(results);
      }
      if (p === '/api/orders' && M === 'POST') {
        const b = await req.json();
        const name = clean(b.name, 100), email = clean(b.email, 150), address = clean(b.address, 200), city = clean(b.city, 80), postal = clean(b.postal, 20);
        if (!name || !/^\S+@\S+\.\S+$/.test(email) || !address || !city || !postal) return J({ error: 'Champs invalides' }, 400);
        if (!Array.isArray(b.items) || !b.items.length || b.items.length > 50) return J({ error: 'Panier vide' }, 400);
        let sub = 0; const lines = [];
        for (const it of b.items) {
          const qty = Math.floor(Number(it.qty));
          const pr = await env.DB.prepare('SELECT id,name,price_cents,stock FROM products WHERE id=? AND active=1').bind(Number(it.id)).first();
          if (!pr || qty < 1 || qty > 99) return J({ error: 'Produit invalide' }, 400);
          if (pr.stock < qty) return J({ error: 'Stock insuffisant : ' + pr.name }, 409);
          sub += pr.price_cents * qty; lines.push({ pr, qty });
        }
        const ship = sub >= FREE_SHIP ? 0 : SHIP, id = 'NV-' + crypto.randomUUID().slice(0, 6).toUpperCase();
        const st = [env.DB.prepare('INSERT INTO orders(id,name,email,address,city,postal,shipping_cents,total_cents) VALUES(?,?,?,?,?,?,?,?)').bind(id, name, email, address, city, postal, ship, sub + ship)];
        for (const { pr, qty } of lines) {
          st.push(env.DB.prepare('INSERT INTO order_items(order_id,product_id,name,price_cents,qty) VALUES(?,?,?,?,?)').bind(id, pr.id, pr.name, pr.price_cents, qty));
          st.push(env.DB.prepare('UPDATE products SET stock=stock-? WHERE id=? AND stock>=?').bind(qty, pr.id, qty));
        }
        await env.DB.batch(st);
        return J({ id, total_cents: sub + ship }, 201);
      }
      if (p === '/api/track' && M === 'GET') {
        const o = await env.DB.prepare('SELECT id,status,total_cents,created_at FROM orders WHERE id=? AND lower(email)=lower(?)').bind(clean(url.searchParams.get('id'), 20), clean(url.searchParams.get('email'), 150)).first();
        return o ? J(o) : J({ error: 'Commande introuvable' }, 404);
      }

      // ---------- ADMIN ----------
      if (p === '/api/admin/login' && M === 'POST') {
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        await env.DB.prepare("DELETE FROM login_attempts WHERE at < datetime('now','-15 minutes')").run();
        const n = await env.DB.prepare('SELECT COUNT(*) c FROM login_attempts WHERE ip=?').bind(ip).first();
        if (n.c >= 5) return J({ error: 'Trop de tentatives. Réessayez dans 15 min.' }, 429);
        const { password } = await req.json();
        const ok = same(await hmac(env.SESSION_SECRET, String(password || '')), await hmac(env.SESSION_SECRET, env.ADMIN_PASSWORD));
        if (!ok) { await env.DB.prepare('INSERT INTO login_attempts(ip) VALUES(?)').bind(ip).run(); return J({ error: 'Mot de passe incorrect' }, 401); }
        const exp = String(Date.now() + 12 * 3600e3);
        await log(env, 'login', ip);
        return J({ ok: true }, 200, { 'set-cookie': `nova_admin=${exp}.${await hmac(env.SESSION_SECRET, exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200` });
      }
      if (p === '/api/admin/logout') return J({ ok: true }, 200, { 'set-cookie': 'nova_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0' });
      if (!p.startsWith('/api/admin/')) return J({ error: 'Not found' }, 404);
      if (!(await isAdmin(req, env))) return J({ error: 'Non autorisé' }, 401);
      if (M !== 'GET' && !(req.headers.get('content-type') || '').includes('application/json')) return J({ error: 'Bad request' }, 400);

      if (p === '/api/admin/me') return J({ ok: true });
      if (p === '/api/admin/stats') {
        const q = (s) => env.DB.prepare(s).first();
        return J({
          revenue: (await q("SELECT COALESCE(SUM(total_cents),0) v FROM orders WHERE status!='cancelled'")).v,
          orders: (await q('SELECT COUNT(*) v FROM orders')).v,
          pending: (await q("SELECT COUNT(*) v FROM orders WHERE status='new'")).v,
          products: (await q('SELECT COUNT(*) v FROM products')).v,
          customers: (await q('SELECT COUNT(DISTINCT lower(email)) v FROM orders')).v,
          lowStock: (await env.DB.prepare('SELECT name,stock FROM products WHERE stock<=5 AND active=1 ORDER BY stock LIMIT 10').all()).results,
        });
      }
      if (p === '/api/admin/products' && M === 'GET') return J((await env.DB.prepare('SELECT * FROM products ORDER BY id DESC').all()).results);
      if (p === '/api/admin/products' && M === 'POST') {
        const b = await req.json();
        const r = await env.DB.prepare('INSERT INTO products(name,category,price_cents,old_price_cents,stock,image_url,description,active) VALUES(?,?,?,?,?,?,?,?)')
          .bind(clean(b.name, 120), clean(b.category, 40), Math.round(b.price * 100), b.old_price ? Math.round(b.old_price * 100) : null, Math.max(0, parseInt(b.stock) || 0), clean(b.image_url, 500), clean(b.description, 2000), b.active ? 1 : 0).run();
        await log(env, 'product_add', b.name); return J({ id: r.meta.last_row_id }, 201);
      }
      let m;
      if ((m = p.match(/^\/api\/admin\/products\/(\d+)$/))) {
        if (M === 'PUT') {
          const b = await req.json();
          await env.DB.prepare('UPDATE products SET name=?,category=?,price_cents=?,old_price_cents=?,stock=?,image_url=?,description=?,active=? WHERE id=?')
            .bind(clean(b.name, 120), clean(b.category, 40), Math.round(b.price * 100), b.old_price ? Math.round(b.old_price * 100) : null, Math.max(0, parseInt(b.stock) || 0), clean(b.image_url, 500), clean(b.description, 2000), b.active ? 1 : 0, m[1]).run();
          await log(env, 'product_edit', '#' + m[1] + ' ' + b.name); return J({ ok: true });
        }
        if (M === 'DELETE') { await env.DB.prepare('DELETE FROM products WHERE id=?').bind(m[1]).run(); await log(env, 'product_delete', '#' + m[1]); return J({ ok: true }); }
      }
      if (p === '/api/admin/orders' && M === 'GET') {
        const { results } = await env.DB.prepare('SELECT * FROM orders ORDER BY created_at DESC LIMIT 200').all();
        for (const o of results) o.items = (await env.DB.prepare('SELECT name,price_cents,qty FROM order_items WHERE order_id=?').bind(o.id).all()).results;
        return J(results);
      }
      if ((m = p.match(/^\/api\/admin\/orders\/([\w-]+)$/)) && M === 'PUT') {
        const { status } = await req.json();
        if (!['new', 'paid', 'shipped', 'delivered', 'cancelled'].includes(status)) return J({ error: 'Statut invalide' }, 400);
        await env.DB.prepare('UPDATE orders SET status=? WHERE id=?').bind(status, m[1]).run();
        await log(env, 'order_status', m[1] + ' → ' + status); return J({ ok: true });
      }
      if (p === '/api/admin/customers') return J((await env.DB.prepare('SELECT lower(email) email, MAX(name) name, MAX(city) city, COUNT(*) orders, SUM(total_cents) spent FROM orders GROUP BY lower(email) ORDER BY spent DESC').all()).results);
      if (p === '/api/admin/log') return J((await env.DB.prepare('SELECT at,action,detail FROM audit_log ORDER BY id DESC LIMIT 100').all()).results);
      return J({ error: 'Not found' }, 404);
    } catch (e) { return J({ error: 'Erreur serveur' }, 500); }
  },
};
