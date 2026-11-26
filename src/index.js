
const ITERATIONS = 100000;
const enc = new TextEncoder();
const SESSION_DAYS = 7;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function randomHex(length = 32) {
  return Array.from(crypto.getRandomValues(new Uint8Array(length)),
    b => b.toString(16).padStart(2, "0")).join("");
}

function hexBytes(hex) {
  return new Uint8Array(hex.match(/.{2}/g).map(x => parseInt(x, 16)));
}

async function digest(value) {
  const result = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return Array.from(new Uint8Array(result),
    b => b.toString(16).padStart(2, "0")).join("");
}

async function makePassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: hexBytes(salt),
    iterations: ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  return Array.from(new Uint8Array(result),
    b => b.toString(16).padStart(2, "0")).join("");
}

function equal(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let result = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    result |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return result === 0;
}

function cookie(request, name) {
  const all = request.headers.get("Cookie") || "";
  const item = all.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function setCookie(token) {
  return `__Host-capstify_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearCookie() {
  return "__Host-capstify_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

async function userCount(env) {
  const r = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM users"
  ).first();
  return Number(r?.total || 0);
}

async function currentUser(request, env) {
  const token = cookie(request, "__Host-capstify_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  return await env.DB.prepare(`
    SELECT users.id, users.name, users.username
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    LIMIT 1
  `).bind(await digest(token), new Date().toISOString()).first();
}

async function createSession(userId, env) {
  const token = randomHex(32);
  await env.DB.prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).bind(
    userId,
    await digest(token),
    new Date(Date.now() + SESSION_DAYS * 86400000).toISOString()
  ).run();
  return token;
}

async function dashboardStats(env) {
  return await env.DB.prepare(`
    SELECT
      (SELECT COUNT(*) FROM orders
       WHERE date(created_at) = date('now', '+7 hours')) AS orders_today,
      (SELECT COUNT(*) FROM products) AS total_products,
      (SELECT COALESCE(SUM(stock),0) FROM products) AS total_stock,
      (SELECT COUNT(*) FROM orders
       WHERE LOWER(COALESCE(order_status,'new'))
       NOT IN ('shipped','delivered','completed','cancelled')) AS pending,
      (SELECT COALESCE(SUM(total_amount),0) FROM orders
       WHERE date(created_at) = date('now', '+7 hours')) AS revenue
  `).first();
}

function validProduct(body) {
  const sku = typeof body.sku === "string" ? body.sku.trim().toUpperCase() : "";
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const variant = typeof body.variant === "string" ? body.variant.trim() : "";
  const price = Number(body.price);
  const stock = Number(body.stock);

  if (!sku || sku.length > 60) return { error: "SKU wajib diisi (maksimal 60 karakter)." };
  if (!name || name.length > 150) return { error: "Nama produk wajib diisi (maksimal 150 karakter)." };
  if (variant.length > 100) return { error: "Varian terlalu panjang." };
  if (!Number.isFinite(price) || price < 0 || price > 1000000000000) {
    return { error: "Harga produk tidak valid." };
  }
  if (!Number.isSafeInteger(stock) || stock < 0 || stock > 1000000000) {
    return { error: "Stok harus berupa bilangan bulat minimal 0." };
  }

  return { sku, name, variant, price, stock };
}

async function api(request, env, path) {
  const method = request.method;

  if (method === "GET" && path === "/api/health") {
    return json({ success: true, app: "Capstify-Admin Z", database: "connected" });
  }

  if (method === "GET" && path === "/api/setup-status") {
    return json({ setupRequired: (await userCount(env)) === 0 });
  }

  if (method === "POST" && !validOrigin(request)) {
    return json({ success: false, message: "Permintaan tidak valid." }, 403);
  }

  if (method === "POST" && path === "/api/setup") {
    if (!env.SETUP_TOKEN) {
      return json({ success: false, message: "SETUP_TOKEN belum dikonfigurasi." }, 500);
    }
    if (await userCount(env) > 0) {
      return json({ success: false, message: "Akun administrator sudah dibuat." }, 403);
    }

    let b;
    try { b = await request.json(); }
    catch { return json({ success: false, message: "Data tidak valid." }, 400); }

    const name = typeof b.name === "string" ? b.name.trim() : "";
    const username = typeof b.username === "string" ? b.username.trim().toLowerCase() : "";
    const password = b.password;

    if (!equal(b.setupToken, env.SETUP_TOKEN)) {
      return json({ success: false, message: "Kode setup salah." }, 403);
    }
    if (!name || name.length > 80 ||
        !/^[a-z0-9_.-]{3,30}$/.test(username) ||
        typeof password !== "string" || password.length < 8 || password.length > 128) {
      return json({ success: false, message: "Data akun tidak valid." }, 400);
    }

    const salt = randomHex(16);
    const hash = await makePassword(password, salt);

    try {
      await env.DB.prepare(`
        INSERT INTO users (name, username, password_hash, role)
        VALUES (?, ?, ?, 'admin')
      `).bind(name, username, salt + ":" + hash).run();

      return json({ success: true, message: "Akun berhasil dibuat." }, 201);
    } catch (e) {
      console.error(e);
      return json({ success: false, message: "Gagal membuat akun." }, 500);
    }
  }

  if (method === "POST" && path === "/api/login") {
    let b;
    try { b = await request.json(); }
    catch { return json({ success: false, message: "Data tidak valid." }, 400); }

    const username = typeof b.username === "string" ? b.username.trim().toLowerCase() : "";
    if (!username || typeof b.password !== "string") {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const user = await env.DB.prepare(`
      SELECT id, name, username, password_hash FROM users
      WHERE username = ? LIMIT 1
    `).bind(username).first();

    if (!user || typeof user.password_hash !== "string") {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const parts = user.password_hash.split(":");
    if (parts.length !== 2 || !/^[a-f0-9]{32}$/.test(parts[0])) {
      return json({ success: false, message: "Data akun tidak valid." }, 500);
    }

    const submitted = await makePassword(b.password, parts[0]);
    if (!equal(submitted, parts[1])) {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const token = await createSession(user.id, env);
    return json({
      success: true,
      user: { name: user.name, username: user.username }
    }, 200, { "Set-Cookie": setCookie(token) });
  }

  if (method === "POST" && path === "/api/logout") {
    const token = cookie(request, "__Host-capstify_session");
    if (token && /^[a-f0-9]{64}$/.test(token)) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(await digest(token)).run();
    }
    return json({ success: true }, 200, { "Set-Cookie": clearCookie() });
  }

  if (method === "GET" && path === "/api/me") {
    const user = await currentUser(request, env);
    if (!user) return json({ success: false }, 401);
    return json({
      success: true,
      user: { name: user.name, username: user.username }
    });
  }

  // Semua endpoint di bawah ini wajib login.
  const user = await currentUser(request, env);
  if (!user) {
    return json({ success: false, message: "Sesi login berakhir. Silakan login kembali." }, 401);
  }

  if (method === "GET" && path === "/api/dashboard") {
    const s = await dashboardStats(env);
    return json({
      success: true,
      stats: {
        ordersToday: Number(s.orders_today || 0),
        totalProducts: Number(s.total_products || 0),
        totalStock: Number(s.total_stock || 0),
        pendingShipments: Number(s.pending || 0),
        revenueToday: Number(s.revenue || 0)
      }
    });
  }

  if (method === "GET" && path === "/api/products") {
    const result = await env.DB.prepare(`
      SELECT id, sku, name, variant, price, stock, created_at
      FROM products ORDER BY id DESC
    `).all();

    return json({ success: true, products: result.results || [] });
  }

  if (method === "POST" && path === "/api/products") {
    let b;
    try { b = await request.json(); }
    catch { return json({ success: false, message: "Data tidak valid." }, 400); }

    const p = validProduct(b);
    if (p.error) return json({ success: false, message: p.error }, 400);

    try {
      await env.DB.prepare(`
        INSERT INTO products (sku, name, variant, price, stock)
        VALUES (?, ?, ?, ?, ?)
      `).bind(p.sku, p.name, p.variant, p.price, p.stock).run();

      await env.DB.prepare(`
        INSERT INTO activity_logs (user_id, action, entity_type, description)
        VALUES (?, 'create', 'product', ?)
      `).bind(user.id, `Menambahkan produk ${p.sku}`).run();

      return json({ success: true, message: "Produk berhasil ditambahkan." }, 201);
    } catch (e) {
      if (String(e).toLowerCase().includes("unique")) {
        return json({ success: false, message: "SKU sudah digunakan produk lain." }, 409);
      }
      console.error(e);
      return json({ success: false, message: "Gagal menyimpan produk." }, 500);
    }
  }

  const productMatch = path.match(/^\/api\/products\/(\d+)$/);

  if (productMatch) {
    const id = Number(productMatch[1]);
    if (!Number.isSafeInteger(id) || id < 1) {
      return json({ success: false, message: "ID produk tidak valid." }, 400);
    }

    if (method === "PUT") {
      let b;
      try { b = await request.json(); }
      catch { return json({ success: false, message: "Data tidak valid." }, 400); }

      const p = validProduct(b);
      if (p.error) return json({ success: false, message: p.error }, 400);

      const old = await env.DB.prepare(
        "SELECT id, stock FROM products WHERE id = ?"
      ).bind(id).first();

      if (!old) return json({ success: false, message: "Produk tidak ditemukan." }, 404);

      const delta = p.stock - Number(old.stock);

      try {
        const statements = [
          env.DB.prepare(`
            UPDATE products
            SET sku = ?, name = ?, variant = ?, price = ?, stock = ?
            WHERE id = ?
          `).bind(p.sku, p.name, p.variant, p.price, p.stock, id)
        ];

        if (delta !== 0) {
          statements.push(env.DB.prepare(`
            INSERT INTO stock_movements
              (product_id, movement_type, quantity, reference, notes)
            VALUES (?, ?, ?, 'EDIT PRODUK', 'Penyesuaian stok melalui modul produk')
          `).bind(id, delta > 0 ? "in" : "out", Math.abs(delta)));
        }

        statements.push(env.DB.prepare(`
          INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          VALUES (?, 'update', 'product', ?, ?)
        `).bind(user.id, id, `Memperbarui produk ${p.sku}`));

        await env.DB.batch(statements);
        return json({ success: true, message: "Produk berhasil diperbarui." });
      } catch (e) {
        if (String(e).toLowerCase().includes("unique")) {
          return json({ success: false, message: "SKU sudah digunakan produk lain." }, 409);
        }
        console.error(e);
        return json({ success: false, message: "Gagal memperbarui produk." }, 500);
      }
    }

    if (method === "DELETE") {
      const product = await env.DB.prepare(
        "SELECT id, sku FROM products WHERE id = ?"
      ).bind(id).first();

      if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);

      const used = await env.DB.prepare(`
        SELECT
          (SELECT COUNT(*) FROM order_items WHERE product_id = ?) AS orders,
          (SELECT COUNT(*) FROM stock_movements WHERE product_id = ?) AS movements
      `).bind(id, id).first();

      if (Number(used.orders) > 0 || Number(used.movements) > 0) {
        return json({
          success: false,
          message: "Produk sudah memiliki riwayat transaksi atau pergerakan stok. Produk tidak bisa dihapus agar riwayat tetap aman."
        }, 409);
      }

      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          VALUES (?, 'delete', 'product', ?, ?)
        `).bind(user.id, id, `Menghapus produk ${product.sku}`),
        env.DB.prepare("DELETE FROM products WHERE id = ?").bind(id)
      ]);

      return json({ success: true, message: "Produk berhasil dihapus." });
    }
  }

  return json({ success: false, message: "Endpoint tidak ditemukan." }, 404);
}

const HTML = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#111116">
<title>Capstify-Admin Z</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#111116;color:#f1f0f5;font-family:Arial,sans-serif}
.hidden{display:none!important}
button,input{font:inherit}
button{cursor:pointer}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:420px;background:#1b1b22;border:1px solid #30303a;border-radius:20px;padding:28px}
.logo{width:50px;height:50px;background:#333044;border-radius:15px;display:grid;place-items:center;font-size:25px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 9px}
.sub{font-size:13px;color:#9998a8;line-height:1.6;margin:0 0 24px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input{width:100%;padding:13px;background:#121218;border:1px solid #393944;border-radius:10px;color:white;outline:none}
input:focus{border-color:#a28be5}
.primary{padding:13px 17px;border:0;border-radius:10px;background:#9b85d4;color:#17131f;font-weight:bold}
.full{width:100%;margin-top:22px}
button:disabled{opacity:.5;cursor:not-allowed}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:#e9a0a0}
.app{display:flex;min-height:100vh}
.sidebar{width:230px;background:#19191f;border-right:1px solid #30303a;padding:23px 15px;flex-shrink:0}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 25px}
.brand-icon{width:40px;height:40px;background:#333044;border-radius:12px;display:grid;place-items:center;font-size:21px}
.brand strong{font-size:14px}
.brand small{display:block;color:#9998a8;font-size:10px;margin-top:4px}
.nav-title{font-size:10px;color:#777684;padding:12px 10px 9px;letter-spacing:1px}
.nav{width:100%;display:flex;gap:10px;text-align:left;padding:13px 12px;margin:3px 0;border:0;border-radius:10px;background:transparent;color:#aaa9b6;font-size:13px}
.nav.active{background:#302b3d;color:#e1d5ff}
.nav.disabled{opacity:.35;cursor:not-allowed}
.main{flex:1;min-width:0;padding:28px}
.header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:28px}
.header h1{font-size:23px}
.header p{font-size:12px;color:#9998a8;margin:7px 0 0}
.user-area{display:flex;align-items:center;gap:12px}
.user-name{font-size:12px;color:#dedbe7}
.logout,.secondary{border:1px solid #393944;background:#22222a;color:#d6d3df;padding:10px 13px;border-radius:9px;font-size:12px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px}
.stat,.panel{background:#1b1b22;border:1px solid #30303a;border-radius:14px;padding:18px}
.stat-icon{font-size:21px;margin-bottom:15px}
.stat-label{font-size:12px;color:#aaa8b6}
.stat-value{font-size:25px;font-weight:bold;margin-top:9px;overflow-wrap:anywhere}
.stat-note{font-size:10px;color:#858392;margin-top:8px}
.revenue{margin-top:15px;background:#1b1b22;border:1px solid #30303a;border-radius:14px;padding:19px}
.revenue-label{font-size:12px;color:#aaa8b6}
.revenue-value{font-size:24px;font-weight:bold;margin-top:10px}
.bottom-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:15px}
.panel h3{font-size:13px;margin:0 0 12px}
.panel p{font-size:12px;color:#9998a8;line-height:1.7;margin:0}
.status{display:inline-block;background:#26382f;color:#a7d5b8;padding:6px 9px;border-radius:20px;font-size:10px}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:17px}
.section-head h2{font-size:17px;margin:0}
.toolbar{display:flex;gap:10px;margin-bottom:15px}
.toolbar input{max-width:360px}
.table-wrap{overflow-x:auto;background:#1b1b22;border:1px solid #30303a;border-radius:13px}
table{width:100%;border-collapse:collapse;min-width:650px}
th,td{text-align:left;padding:14px;border-bottom:1px solid #30303a;font-size:12px}
th{color:#9998a8;font-weight:normal}
td{color:#e5e3eb}
.muted{color:#9998a8}
.action{padding:7px 10px;border:1px solid #454452;border-radius:7px;background:#282731;color:#ddd;font-size:11px;margin-right:4px}
.action.delete{color:#e9a0a0}
.empty{text-align:center;color:#9998a8;padding:35px}
.modal-bg{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;padding:16px;z-index:5}
.modal{width:100%;max-width:480px;max-height:90vh;overflow:auto;background:#1c1b23;border:1px solid #393744;border-radius:17px;padding:23px}
.modal h2{font-size:18px;margin:0 0 17px}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.modal-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:22px}
.notice{font-size:12px;margin-top:12px;color:#e6a5a5;line-height:1.5}
@media(max-width:900px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){
 .app{display:block}
 .sidebar{width:100%;padding:12px 13px;border-right:0;border-bottom:1px solid #30303a}
 .brand{padding:2px 5px 12px}
 .nav-title{display:none}
 .nav-list{display:flex;gap:5px;overflow-x:auto}
 .nav{white-space:nowrap;width:auto;padding:10px;font-size:11px}
 .main{padding:21px 15px}
 .header{align-items:flex-start}
 .header h1{font-size:20px}
 .user-name{display:none}
 .stats{gap:9px}
 .stat{padding:14px}
 .stat-value{font-size:22px}
 .bottom-grid{grid-template-columns:1fr}
 .section-head{align-items:flex-start}
 .form-grid{grid-template-columns:1fr}
 .toolbar{flex-direction:column}
 .toolbar input{max-width:none}
}
</style>
</head>
<body>

<div id="authWrap" class="auth-wrap">
 <div class="auth-card">
  <div class="logo">🧢</div>
  <h1 id="authTitle">Capstify-Admin Z</h1>
  <p id="authSubtitle" class="sub">Sales Management System · Private Workspace</p>
  <form id="setupForm" class="hidden">
   <label>Nama</label><input id="setupName" required maxlength="80">
   <label>Username</label><input id="setupUsername" required maxlength="30">
   <label>Password</label><input id="setupPassword" type="password" required minlength="8">
   <label>Konfirmasi password</label><input id="setupConfirm" type="password" requi
