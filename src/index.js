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
  const r = await env.DB.prepare("SELECT COUNT(*) AS total FROM users").first();
  return Number(r?.total || 0);
}

async function currentUser(request, env) {
  const token = cookie(request, "__Host-capstify_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  return await env.DB.prepare(`
    SELECT users.id, users.name, users.username
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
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

async function readBody(request) {
  try { return await request.json(); }
  catch { return null; }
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
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);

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
      return json({ success: true, message: "Akun berhasil dibuat. Silakan login." }, 201);
    } catch (e) {
      console.error(e);
      return json({ success: false, message: "Gagal membuat akun." }, 500);
    }
  }

  if (method === "POST" && path === "/api/login") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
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
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
        .bind(await digest(token)).run();
    }
    return json({ success: true }, 200, { "Set-Cookie": clearCookie() });
  }

  if (method === "GET" && path === "/api/me") {
    const user = await currentUser(request, env);
    if (!user) return json({ success: false }, 401);
    return json({ success: true, user: { name: user.name, username: user.username } });
  }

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
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const p = validProduct(b);
    if (p.error) return json({ success: false, message: p.error }, 400);

    try {
      const result = await env.DB.prepare(`
        INSERT INTO products (sku, name, variant, price, stock)
        VALUES (?, ?, ?, ?, ?)
      `).bind(p.sku, p.name, p.variant, p.price, p.stock).run();

      const id = Number(result.meta?.last_row_id || 0);
      const statements = [
        env.DB.prepare(`
          INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          VALUES (?, 'create', 'product', ?, ?)
        `).bind(user.id, id || null, `Menambahkan produk ${p.sku}`)
      ];
      if (p.stock > 0 && id) {
        statements.push(env.DB.prepare(`
          INSERT INTO stock_movements
            (product_id, movement_type, quantity, reference, notes)
          VALUES (?, 'in', ?, 'STOK AWAL', 'Stok awal saat produk dibuat')
        `).bind(id, p.stock));
      }
      if (statements.length) await env.DB.batch(statements);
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
      const b = await readBody(request);
      if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
      const p = validProduct(b);
      if (p.error) return json({ success: false, message: p.error }, 400);
      const old = await env.DB.prepare("SELECT id, stock FROM products WHERE id = ?")
        .bind(id).first();
      if (!old) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
      const delta = p.stock - Number(old.stock);

      try {
        const statements = [
          env.DB.prepare(`
            UPDATE products SET sku = ?, name = ?, variant = ?, price = ?, stock = ?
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
      const product = await env.DB.prepare("SELECT id, sku FROM products WHERE id = ?")
        .bind(id).first();
      if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
      const used = await env.DB.prepare(`
        SELECT
          (SELECT COUNT(*) FROM order_items WHERE product_id = ?) AS orders,
          (SELECT COUNT(*) FROM stock_movements WHERE product_id = ?) AS movements
      `).bind(id, id).first();
      if (Number(used.orders) > 0 || Number(used.movements) > 0) {
        return json({
          success: false,
          message: "Produk memiliki riwayat transaksi atau pergerakan stok, jadi tidak bisa dihapus."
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

  if (method === "GET" && path === "/api/stock-movements") {
    const result = await env.DB.prepare(`
      SELECT sm.id, sm.product_id, p.sku, p.name, p.variant,
             sm.movement_type, sm.quantity, sm.reference, sm.notes, sm.created_at
      FROM stock_movements sm
      LEFT JOIN products p ON p.id = sm.product_id
      ORDER BY sm.id DESC LIMIT 200
    `).all();
    return json({ success: true, movements: result.results || [] });
  }

  if (method === "POST" && path === "/api/stock-adjustments") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const id = Number(b.productId);
    const qty = Number(b.quantity);
    const type = b.type;
    const reference = typeof b.reference === "string" ? b.reference.trim().slice(0, 80) : "PENYESUAIAN";
    const notes = typeof b.notes === "string" ? b.notes.trim().slice(0, 250) : "";
    if (!Number.isSafeInteger(id) || id < 1 ||
        !Number.isSafeInteger(qty) || qty < 1 || qty > 1000000000 ||
        !["in", "out"].includes(type)) {
      return json({ success: false, message: "Data penyesuaian stok tidak valid." }, 400);
    }
    const product = await env.DB.prepare("SELECT id, stock, sku FROM products WHERE id = ?")
      .bind(id).first();
    if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
    const nextStock = Number(product.stock) + (type === "in" ? qty : -qty);
    if (nextStock < 0) return json({ success: false, message: "Stok tidak mencukupi." }, 400);
    await env.DB.batch([
      env.DB.prepare("UPDATE products SET stock = ? WHERE id = ?").bind(nextStock, id),
      env.DB.prepare(`
        INSERT INTO stock_movements
          (product_id, movement_type, quantity, reference, notes)
        VALUES (?, ?, ?, ?, ?)
      `).bind(id, type, qty, reference || "PENYESUAIAN", notes),
      env.DB.prepare(`
        INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
        VALUES (?, 'stock_adjustment', 'product', ?, ?)
      `).bind(user.id, id, `Penyesuaian stok ${product.sku}: ${type === "in" ? "+" : "-"}${qty}`)
    ]);
    return json({ success: true, message: "Stok berhasil diperbarui." });
  }

  return json({ success: false, message: "Endpoint tidak ditemukan." }, 404);
}

const HTML = `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#111116">
<title>Capstify-Admin Z</title>
<style>
:root{color-scheme:dark;--bg:#111116;--panel:#1b1b22;--line:#30303a;--muted:#9998a8;--text:#f1f0f5;--accent:#b9a5ed;--accent2:#302b3d;--danger:#e9a0a0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:Arial,sans-serif}
.hidden{display:none!important}
button,input,select,textarea{font:inherit}
button{cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:420px;background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:28px}
.logo,.brand-icon{background:#333044;border-radius:15px;display:grid;place-items:center}
.logo{width:50px;height:50px;font-size:25px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 9px}
.sub{font-size:13px;color:var(--muted);line-height:1.6;margin:0 0 24px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input,select,textarea{width:100%;padding:13px;background:#121218;border:1px solid #393944;border-radius:10px;color:white;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--accent)}
.primary{padding:12px 16px;border:0;border-radius:10px;background:var(--accent);color:#17131f;font-weight:bold}
.full{width:100%;margin-top:22px}
.secondary,.logout{border:1px solid #393944;background:#22222a;color:#d6d3df;padding:10px 13px;border-radius:9px;font-size:12px}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:var(--danger);min-height:18px}
.app{display:flex;min-height:100vh}
.sidebar{width:230px;background:#19191f;border-right:1px solid var(--line);padding:23px 15px;flex-shrink:0}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 25px}
.brand-icon{width:40px;height:40px;font-size:21px}
.brand strong{font-size:14px}.brand small{display:block;color:var(--muted);font-size:10px;margin-top:4px}
.nav-title{font-size:10px;color:#777684;padding:12px 10px 9px;letter-spacing:1px}
.nav{width:100%;display:flex;gap:10px;text-align:left;padding:13px 12px;margin:3px 0;border:0;border-radius:10px;background:transparent;color:#aaa9b6;font-size:13px}
.nav.active{background:var(--accent2);color:#e1d5ff}
.main{flex:1;min-width:0;padding:28px}
.header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:28px}
.header h1{font-size:23px}.header p{font-size:12px;color:var(--muted);margin:7px 0 0}
.user-area{display:flex;align-items:center;gap:12px}.user-name{font-size:12px;color:#dedbe7}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px}
.stat,.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}
.stat-icon{font-size:21px;margin-bottom:15px}.stat-label{font-size:12px;color:#aaa8b6}
.stat-value{font-size:25px;font-weight:bold;margin-top:9px;overflow-wrap:anywhere}
.stat-note{font-size:10px;color:#858392;margin-top:8px}
.revenue{margin-top:15px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:19px}
.revenue-label{font-size:12px;color:#aaa8b6}.revenue-value{font-size:24px;font-weight:bold;margin-top:10px}
.bottom-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:15px}
.panel h3{font-size:13px;margin:0 0 12px}.panel p{font-size:12px;color:var(--muted);line-height:1.7;margin:0}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:17px}
.section-head h2{font-size:17px;margin:0}
.toolbar{display:flex;gap:10px;margin-bottom:15px}.toolbar input{max-width:360px}
.table-wrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:13px}
table{width:100%;border-collapse:collapse;min-width:650px}
th,td{text-align:left;padding:14px;border-bottom:1px solid var(--line);font-size:12px}
th{color:var(--muted);font-weight:normal}td{color:#e5e3eb}
.muted{color:var(--muted)}.action{padding:7px 10px;border:1px solid #454452;border-radius:7px;background:#282731;color:#ddd;font-size:11px;margin-right:4px}
.action.delete{color:var(--danger)}.empty{text-align:center;color:var(--muted);padding:35px}
.modal-bg{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center;padding:16px;z-index:5}
.modal{width:100%;max-width:480px;max-height:90vh;overflow:auto;background:#1c1b23;border:1px solid #393744;border-radius:17px;padding:23px}
.modal h2{font-size:18px;margin:0 0 17px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.modal-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:22px}
.notice{font-size:12px;margin-top:12px;color:var(--danger);line-height:1.5;min-height:18px}
.toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:20;background:#302b3d;border:1px solid #51476a;padding:12px 17px;border-radius:12px;font-size:13px;box-shadow:0 8px 30px #0008;max-width:90vw}
@media(max-width:900px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){
 .app{display:block}.sidebar{width:100%;padding:12px 13px;border-right:0;border-bottom:1px solid var(--line)}
 .brand{padding:2px 5px 12px}.nav-title{display:none}.nav-list{display:flex;gap:5px;overflow-x:auto}
 .nav{white-space:nowrap;width:auto;padding:10px;font-size:11px}.main{padding:21px 15px}
 .header{align-items:flex-start}.header h1{font-size:20px}.user-name{display:none}
 .stats{gap:9px}.stat{padding:14px}.stat-value{font-size:22px}
 .bottom-grid{grid-template-columns:1fr}.section-head{align-items:flex-start}
 .form-grid{grid-template-columns:1fr}.toolbar{flex-direction:column}.toolbar input{max-width:none}
}
</style>
</head>
<body>
<div id="authWrap" class="auth-wrap">
 <div class="auth-card">
  <div class="logo">🧢</div>
  <h1 id="authTitle">Capstify-Admin Z</h1>
  <p id="authSubtitle" class="sub">Sales Management System · Private Workspace</p>
  <form id="loginForm">
   <label>Username</label><input id="loginUsername" autocomplete="username" required>
   <label>Password</label><input id="loginPassword" type="password" autocomplete="current-password" required>
   <button class="primary full" type="submit" id="loginButton">Masuk ke Dashboard</button>
  </form>
  <form id="setupForm" class="hidden">
   <label>Nama</label><input id="setupName" required maxlength="80">
   <label>Username</label><input id="setupUsername" required maxlength="30" autocomplete="username">
   <label>Password (minimal 8 karakter)</label><input id="setupPassword" type="password" required minlength="8" autocomplete="new-password">
   <label>Konfirmasi password</label><input id="setupConfirm" type="password" required minlength="8" autocomplete="new-password">
   <label>Setup token</label><input id="setupToken" type="password" required autocomplete="off">
   <button class="primary full" type="submit" id="setupButton">Buat Administrator</button>
  </form>
  <div id="authMessage" class="message" role="status"></div>
 </div>
</div>

<div id="app" class="app hidden">
 <aside class="sidebar">
  <div class="brand"><div class="brand-icon">🧢</div><div><strong>Capstify-Admin Z</strong><small>PRIVATE WORKSPACE</small></div></div>
  <div class="nav-title">MENU UTAMA</div>
  <div class="nav-list">
   <button class="nav active" data-page="dashboard">▦ Dashboard</button>
   <button class="nav" data-page="products">▣ Produk & SKU</button>
   <button class="nav" data-page="stock">⇄ Pergerakan Stok</button>
  </div>
 </aside>
 <main class="main">
  <header class="header">
   <div><h1 id="pageTitle">Dashboard</h1><p id="pageSubtitle">Ringkasan aktivitas operasional</p></div>
   <div class="user-area"><span id="userName" class="user-name"></span><button id="logoutButton" class="logout" type="button">Keluar</button></div>
  </header>

  <section id="dashboardPage">
   <div class="stats">
    <div class="stat"><div class="stat-icon">🧾</div><div class="stat-label">Pesanan Hari Ini</div><div id="ordersToday" class="stat-value">—</div><div class="stat-note">Data pesanan masuk hari ini</div></div>
    <div class="stat"><div class="stat-icon">🧢</div><div class="stat-label">Total Produk</div><div id="totalProducts" class="stat-value">—</div><div class="stat-note">Jumlah SKU terdaftar</div></div>
    <div class="stat"><div class="stat-icon">📦</div><div class="stat-label">Total Stok</div><div id="totalStock" class="stat-value">—</div><div class="stat-note">Akumulasi stok produk</div></div>
    <div class="stat"><div class="stat-icon">🚚</div><div class="stat-label">Pesanan Diproses</div><div id="pendingShipments" class="stat-value">—</div><div class="stat-note">Belum selesai / dibatalkan</div></div>
   </div>
   <div class="revenue"><div class="revenue-label">Omzet Hari Ini</div><div id="revenueToday" class="revenue-value">Rp0</div></div>
   <div class="bottom-grid">
    <div class="panel"><h3>Status Sistem</h3><p><span class="status">● Database terhubung</span><br><br>Data tersimpan di Cloudflare D1. Gunakan menu Produk & SKU untuk mengelola katalog dan stok.</p></div>
    <div class="panel"><h3>Catatan Operasional</h3><p>Pastikan SKU dan varian produk sudah benar sebelum mencatat pesanan. Perubahan stok akan masuk ke riwayat pergerakan stok.</p></div>
   </div>
  </section>

  <section id="productsPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Produk</h2><p class="muted">Kelola SKU, varian, harga, dan stok fisik.</p></div><button id="addProductButton" class="primary" type="button">＋ Tambah Produk</button></div>
   <div class="toolbar"><input id="productSearch" type="search" placeholder="Cari SKU, nama, atau varian..."><button id="refreshProducts" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>SKU</th><th>Nama Produk</th><th>Varian</th><th>Harga</th><th>Stok</th><th>Aksi</th></tr></thead><tbody id="productsBody"><tr><td colspan="6" class="empty">Memuat produk...</td></tr></tbody></table></div>
  </section>

  <section id="stockPage" class="hidden">
   <div class="section-head"><div><h2>Pergerakan Stok</h2><p class="muted">Riwayat stok masuk dan keluar.</p></div><button id="adjustStockButton" class="primary" type="button">＋ Penyesuaian Stok</button></div>
   <div class="toolbar"><button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Waktu</th><th>SKU</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr></thead><tbody id="stockBody"><tr><td colspan="7" class="empty">Memuat riwayat...</td></tr></tbody></table></div>
  </section>
 </main>
</div>

<div id="productModal" class="modal-bg hidden">
 <div class="modal">
  <h2 id="productModalTitle">Tambah Produk</h2>
  <form id="productForm">
   <div class="form-grid">
    <div><label>SKU</label><input id="productSku" required maxlength="60" placeholder="Contoh: CAP-BLK-001"></div>
    <div><label>Nama Produk</label><input id="productName" required maxlength="150" placeholder="Nama produk"></div>
    <div><label>Varian</label><input id="productVariant" maxlength="100" placeholder="Warna / ukuran"></div>
    <div><label>Harga (Rp)</label><input id="productPrice" type="number" min="0" step="1" required></div>
    <div><label>Stok Fisik</label><input id="productStock" type="number" min="0" step="1" required></div>
   </div>
   <div id="productNotice" class="notice"></div>
   <div class="modal-actions"><button id="cancelProduct" class="secondary" type="button">Batal</button><button id="saveProduct" class="primary" type="submit">Simpan Produk</button></div>
  </form>
 </div>
</div>

<div id="stockModal" class="modal-bg hidden">
 <div class="modal">
  <h2>Penyesuaian Stok</h2>
  <form id="stockForm">
   <label>Produk</label><select id="stockProduct" required><option value="">Pilih produk</option></select>
   <div class="form-grid">
    <div><label>Jenis</label><select id="stockType"><option value="in">Stok Masuk (+)</option><option value="out">Stok Keluar (-)</option></select></div>
    <div><label>Jumlah</label><input id="stockQuantity" type="number" min="1" step="1" required></div>
   </div>
   <label>Referensi</label><input id="stockReference" maxlength="80" placeholder="Contoh: RESTOCK / KOREKSI">
   <label>Catatan</label><textarea id="stockNotes" rows="2" maxlength="250"></textarea>
   <div id="stockNotice" class="notice"></div>
   <div class="modal-actions"><button id="cancelStock" class="secondary" type="button">Batal</button><button class="primary" type="submit" id="saveStock">Simpan Penyesuaian</button></div>
  </form>
 </div>
</div>
<div id="toast" class="toast hidden" role="status"></div>

<script>
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let products = [];
  let editingId = null;
  let toastTimer = null;

  const money = (n) => new Intl.NumberFormat("id-ID", {
    style: "currency", currency: "IDR", maximumFractionDigits: 0
  }).format(Number(n || 0));
  const number = (n) => new Intl.NumberFormat("id-ID").format(Number(n || 0));
  const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[ch]));
  const showToast = (message) => {
    $("toast").textContent = message;
    $("toast").classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $("toast").classList.add("hidden"), 2800);
  };
  const setAuthMessage = (message) => { $("authMessage").textContent = message || ""; };

  async function apiFetch(path, options = {}) {
    const response = await fetch(path, {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: options.body ? { "Content-Type": "application/json" } : {},
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    let data;
    try { data = await response.json(); }
    catch { throw new Error("Server mengirim respons yang tidak dapat dibaca."); }
    if (!response.ok || data.success === false) {
      if (response.status === 401 && path !== "/api/login" && path !== "/api/me") {
        showAuth();
      }
      throw new Error(data.message || "Permintaan gagal.");
    }
    return data;
  }

  function showAuth() {
    $("app").classList.add("hidden");
    $("authWrap").classList.remove("hidden");
    $("loginForm").classList.remove("hidden");
    $("setupForm").classList.add("hidden");
    setAuthMessage("Sesi berakhir. Silakan masuk kembali.");
  }

  async function initialize() {
    try {
      const status = await apiFetch("/api/setup-status");
      if (status.setupRequired) {
        $("loginForm").classList.add("hidden");
        $("setupForm").classList.remove("hidden");
        $("authTitle").textContent = "Buat Administrator";
        $("authSubtitle").textContent = "Konfigurasi awal Capstify-Admin Z";
        return;
      }
      try {
        const me = await apiFetch("/api/me");
        enterApp(me.user);
      } catch {
        $("loginForm").classList.remove("hidden");
        $("setupForm").classList.add("hidden");
      }
    } catch (error) {
      setAuthMessage(error.message);
    }
  }

  function enterApp(user) {
    $("authWrap").classList.add("hidden");
    $("app").classList.remove("hidden");
    $("userName").textContent = user?.name || user?.username || "Administrator";
    loadDashboard();
  }

  $("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("loginButton");
    button.disabled = true;
    setAuthMessage("Memeriksa akun...");
    try {
      const result = await apiFetch("/api/login", {
        method: "POST",
        body: { username: $("loginUsername").value, password: $("loginPassword").value }
      });
      $("loginPassword").value = "";
      setAuthMessage("");
      enterApp(result.user);
    } catch (error) {
      setAuthMessage(error.message);
    } finally {
      button.disabled = false;
    }
  });

  $("setupForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("setupButton");
    if ($("setupPassword").value !== $("setupConfirm").value) {
      setAuthMessage("Konfirmasi password tidak sama.");
      return;
    }
    button.disabled = true;
    setAuthMessage("Membuat akun administrator...");
    try {
      const result = await apiFetch("/api/setup", {
        method: "POST",
        body: {
          name: $("setupName").value,
          username: $("setupUsername").value,
          password: $("setupPassword").value,
          setupToken: $("setupToken").value
        }
      });
      $("setupForm").classList.add("hidden");
      $("loginForm").classList.remove("hidden");
      $("authTitle").textContent = "Capstify-Admin Z";
      $("authSubtitle").textContent = "Akun berhasil dibuat. Silakan login.";
      $("loginUsername").value = $("setupUsername").value;
      $("setupPassword").value = "";
      $("setupConfirm").value = "";
      $("setupToken").value = "";
      setAuthMessage(result.message);
    } catch (error) {
      setAuthMessage(error.message);
    } finally {
      button.disabled = false;
    }
  });

  $("logoutButton").addEventListener("click", async () => {
    try { await apiFetch("/api/logout", { method: "POST", body: {} }); }
    catch (_) {}
    showAuth();
  });

  async function loadDashboard() {
    try {
      const data = await apiFetch("/api/dashboard");
      const s = data.stats;
      $("ordersToday").textContent = number(s.ordersToday);
      $("totalProducts").textContent = number(s.totalProducts);
      $("totalStock").textContent = number(s.totalStock);
      $("pendingShipments").textContent = number(s.pendingShipments);
      $("revenueToday").textContent = money(s.revenueToday);
    } catch (error) {
      showToast(error.message);
    }
  }

  function setPage(page) {
    const pages = ["dashboard", "products", "stock"];
    if (!pages.includes(page)) return;
    pages.forEach(name => $(name + "Page").classList.toggle("hidden", name !== page));
    document.querySelectorAll(".nav").forEach(button => {
      button.classList.toggle("active", button.dataset.page === page);
    });
    const titles = {
      dashboard: ["Dashboard", "Ringkasan aktivitas operasional"],
      products: ["Produk & SKU", "Kelola katalog dan stok fisik"],
      stock: ["Pergerakan Stok", "Riwayat stok masuk dan keluar"]
    };
    $("pageTitle").textContent = titles[page][0];
    $("pageSubtitle").textContent = titles[page][1];
    if (page === "dashboard") loadDashboard();
    if (page === "products") loadProducts();
    if (page === "stock") loadStockMovements();
  }

  document.querySelectorAll(".nav").forEach(button => {
    button.addEventListener("click", () => setPage(button.dataset.page));
  });

  async function loadProducts() {
    $("productsBody").innerHTML = '<tr><td colspan="6" class="empty">Memuat produk...</td></tr>';
    try {
      const data = await apiFetch("/api/products");
      products = data.products || [];
      renderProducts();
    } catch (error) {
      $("productsBody").innerHTML = '<tr><td colspan="6" class="empty">' + escapeHtml(error.message) + '</td></tr>';
    }
  }

  function renderProducts() {
    const query = $("productSearch").value.trim().toLowerCase();
    const filtered = products.filter(p =>
      [p.sku, p.name, p.variant].some(v => String(v || "").toLowerCase().includes(query))
    );
    if (!filtered.length) {
      $("productsBody").innerHTML = '<tr><td colspan="6" class="empty">Belum ada produk yang cocok.</td></tr>';
      return;
    }
    $("productsBody").innerHTML = filtered.map(p => \`
      <tr>
        <td><strong>\${escapeHtml(p.sku)}</strong></td>
        <td>\${escapeHtml(p.name)}</td>
        <td>\${escapeHtml(p.variant || "-")}</td>
        <td>\${money(p.price)}</td>
        <td>\${number(p.stock)}</td>
        <td>
          <button class="action" data-edit="\${Number(p.id)}" type="button">Edit</button>
          <button class="action delete" data-delete="\${Number(p.id)}" type="button">Hapus</button>
        </td>
      </tr>\`).join("");
    $("productsBody").querySelectorAll("[data-edit]").forEach(button => {
      button.addEventListener("click", () => openProductModal(Number(button.dataset.edit)));
    });
    $("productsBody").querySelectorAll("[data-delete]").forEach(button => {
      button.addEventListener("click", () => deleteProduct(Number(button.dataset.delete)));
    });
  }

  $("productSearch").addEventListener("input", renderProducts);
  $("refreshProducts").addEventListener("click", loadProducts);
  $("addProductButton").addEventListener("click", () => openProductModal());

  function openProductModal(id = null) {
    editingId = id;
    $("productForm").reset();
    $("productNotice").textContent = "";
    const product = id ? products.find(p => Number(p.id) === id) : null;
    $("productModalTitle").textContent = product ? "Edit Produk" : "Tambah Produk";
    $("productSku").value = product?.sku || "";
    $("productName").value = product?.name || "";
    $("productVariant").value = product?.variant || "";
    $("productPrice").value = product?.price ?? 0;
    $("productStock").value = product?.stock ?? 0;
    $("productModal").classList.remove("hidden");
  }

  function closeProductModal() {
    $("productModal").classList.add("hidden");
    editingId = null;
  }
  $("cancelProduct").addEventListener("click", closeProductModal);
  $("productModal").addEventListener("click", event => {
    if (event.target === $("productModal")) closeProductModal();
  });

  $("productForm").addEventListener("submit", async event => {
    event.preventDefault();
    const button = $("saveProduct");
    button.disabled = true;
    $("productNotice").textContent = "";
    const body = {
      sku: $("productSku").value,
      name: $("productName").value,
      variant: $("productVariant").value,
      price: Number($("productPrice").value),
      stock: Number($("productStock").value)
    };
    try {
      const path = editingId ? "/api/products/" + editingId : "/api/products";
      await apiFetch(path, { method: editingId ? "PUT" : "POST", body });
      closeProductModal();
      showToast(editingId ? "Produk berhasil diperbarui." : "Produk berhasil ditambahkan.");
      await loadProducts();
      await loadDashboard();
    } catch (error) {
      $("productNotice").textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  async function deleteProduct(id) {
    const product = products.find(p => Number(p.id) === id);
    if (!product) return;
    if (!confirm("Hapus produk " + product.sku + "?\\nTindakan ini tidak dapat dibatalkan.")) return;
    try {
      const result = await apiFetch("/api/products/" + id, { method: "DELETE" });
      showToast(result.message || "Produk dihapus.");
      await loadProducts();
      await loadDashboard();
    } catch (error) {
      showToast(error.message);
    }
  }

  async function loadStockMovements() {
    $("stockBody").innerHTML = '<tr><td colspan="7" class="empty">Memuat riwayat...</td></tr>';
    try {
      const data = await apiFetch("/api/stock-movements");
      const rows = data.movements || [];
      if (!rows.length) {
        $("stockBody").innerHTML = '<tr><td colspan="7" class="empty">Belum ada pergerakan stok.</td></tr>';
        return;
      }
      $("stockBody").innerHTML = rows.map(row => {
        const incoming = row.movement_type === "in";
        const date = row.created_at ? new Date(row.created_at).toLocaleString("id-ID") : "-";
        return \`<tr>
          <td>\${escapeHtml(date)}</td>
          <td><strong>\${escapeHtml(row.sku || "-")}</strong></td>
          <td>\${escapeHtml(row.name || "-")} \${escapeHtml(row.variant || "")}</td>
          <td>\${incoming ? "Masuk" : "Keluar"}</td>
          <td>\${incoming ? "+" : "-"}\${number(row.quantity)}</td>
          <td>\${escapeHtml(row.reference || "-")}</td>
          <td>\${escapeHtml(row.notes || "-")}</td>
        </tr>\`;
      }).join("");
    } catch (error) {
      $("stockBody").innerHTML = '<tr><td colspan="7" class="empty">' + escapeHtml(error.message) + '</td></tr>';
    }
  }

  $("refreshStock").addEventListener("click", loadStockMovements);
  $("adjustStockButton").addEventListener("click", async () => {
    try {
      const data = await apiFetch("/api/products");
      products = data.products || [];
      if (!products.length) {
        showToast("Tambahkan produk terlebih dahulu.");
        return;
      }
      $("stockProduct").innerHTML = '<option value="">Pilih produk</option>' +
        products.map(p => \`<option value="\${Number(p.id)}">\${escapeHtml(p.sku)} — \${escapeHtml(p.name)} (stok \${number(p.stock)})</option>\`).join("");
      $("stockForm").reset();
      $("stockNotice").textContent = "";
      $("stockModal").classList.remove("hidden");
    } catch (error) {
      showToast(error.message);
    }
  });

  function closeStockModal() { $("stockModal").classList.add("hidden"); }
  $("cancelStock").addEventListener("click", closeStockModal);
  $("stockModal").addEventListener("click", event => {
    if (event.target === $("stockModal")) closeStockModal();
  });

  $("stockForm").addEventListener("submit", async event => {
    event.preventDefault();
    const button = $("saveStock");
    button.disabled = true;
    $("stockNotice").textContent = "";
    try {
      const result = await apiFetch("/api/stock-adjustments", {
        method: "POST",
        body: {
          productId: Number($("stockProduct").value),
          type: $("stockType").value,
          quantity: Number($("stockQuantity").value),
          reference: $("stockReference").value,
          notes: $("stockNotes").value
        }
      });
      closeStockModal();
      showToast(result.message || "Stok diperbarui.");
      await loadStockMovements();
      await loadDashboard();
    } catch (error) {
      $("stockNotice").textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  initialize();
})();
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await api(request, env, url.pathname);
      } catch (error) {
        console.error("API error:", error);
        return json({ success: false, message: "Terjadi kesalahan server." }, 500);
      }
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    return new Response(HTML, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin"
      }
    });
  }
};
