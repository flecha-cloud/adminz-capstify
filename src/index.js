
const ITERATIONS = 100000;
const SESSION_DAYS = 7;
const enc = new TextEncoder();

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
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function hexBytes(hex) {
  return new Uint8Array(hex.match(/.{2}/g).map(x => parseInt(x, 16)));
}

async function digest(value) {
  const result = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, "0")).join("");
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

  return Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, "0")).join("");
}

function equal(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let result = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    result |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return result === 0;
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(x => x.trim())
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
  const result = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM users"
  ).first();
  return Number(result?.total || 0);
}

async function createSession(userId, env) {
  const token = randomHex(32);
  const tokenHash = await digest(token);
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).bind(userId, tokenHash, expires).run();

  return token;
}

async function getCurrentUser(request, env) {
  const token = getCookie(request, "__Host-capstify_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const tokenHash = await digest(token);

  return await env.DB.prepare(`
    SELECT users.id, users.name, users.username
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, new Date().toISOString()).first();
}

async function getDashboardStats(env) {
  return await env.DB.prepare(`
    SELECT
      (SELECT COUNT(*)
       FROM orders
       WHERE date(created_at) = date('now', '+7 hours')
      ) AS orders_today,

      (SELECT COUNT(*)
       FROM products
      ) AS total_products,

      (SELECT COALESCE(SUM(stock), 0)
       FROM products
      ) AS total_stock,

      (SELECT COUNT(*)
       FROM orders
       WHERE LOWER(COALESCE(order_status, 'new'))
         NOT IN ('shipped', 'delivered', 'completed', 'cancelled')
      ) AS pending_shipments,

      (SELECT COALESCE(SUM(total_amount), 0)
       FROM orders
       WHERE date(created_at) = date('now', '+7 hours')
      ) AS revenue_today
  `).first();
}

async function handleAPI(request, env, path) {
  if (request.method === "GET" && path === "/api/health") {
    return json({
      success: true,
      app: "Capstify-Admin Z",
      database: "connected"
    });
  }

  if (request.method === "GET" && path === "/api/setup-status") {
    return json({ setupRequired: await userCount(env) === 0 });
  }

  if (request.method === "POST" && !validOrigin(request)) {
    return json({ success: false, message: "Permintaan tidak valid." }, 403);
  }

  if (request.method === "POST" && path === "/api/setup") {
    if (!env.SETUP_TOKEN) {
      return json({
        success: false,
        message: "SETUP_TOKEN belum dikonfigurasi."
      }, 500);
    }

    if (await userCount(env) > 0) {
      return json({
        success: false,
        message: "Akun administrator sudah dibuat."
      }, 403);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Data tidak valid." }, 400);
    }

    const name = typeof body.name === "string" ? body.name.trim() : "";
    const username = typeof body.username === "string"
      ? body.username.trim().toLowerCase() : "";
    const password = body.password;

    if (!equal(body.setupToken, env.SETUP_TOKEN)) {
      return json({ success: false, message: "Kode setup salah." }, 403);
    }

    if (!name || name.length > 80) {
      return json({ success: false, message: "Nama tidak valid." }, 400);
    }

    if (!/^[a-z0-9_.-]{3,30}$/.test(username)) {
      return json({ success: false, message: "Username tidak valid." }, 400);
    }

    if (typeof password !== "string" || password.length < 8 || password.length > 128) {
      return json({ success: false, message: "Password minimal 8 karakter." }, 400);
    }

    const salt = randomHex(16);
    const passwordHash = await makePassword(password, salt);

    try {
      await env.DB.prepare(`
        INSERT INTO users (name, username, password_hash, role)
        VALUES (?, ?, ?, 'admin')
      `).bind(name, username, salt + ":" + passwordHash).run();

      return json({
        success: true,
        message: "Akun berhasil dibuat. Silakan login."
      }, 201);
    } catch (error) {
      console.error("SETUP ERROR:", error?.stack || error);
      return json({
        success: false,
        message: "Gagal menyimpan akun."
      }, 500);
    }
  }

  if (request.method === "POST" && path === "/api/login") {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Data tidak valid." }, 400);
    }

    const username = typeof body.username === "string"
      ? body.username.trim().toLowerCase() : "";
    const password = body.password;

    if (!username || typeof password !== "string") {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const user = await env.DB.prepare(`
      SELECT id, name, username, password_hash
      FROM users WHERE username = ? LIMIT 1
    `).bind(username).first();

    if (!user || typeof user.password_hash !== "string") {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const parts = user.password_hash.split(":");

    if (parts.length !== 2 || !/^[a-f0-9]{32}$/.test(parts[0])) {
      return json({ success: false, message: "Data akun tidak valid." }, 500);
    }

    const submitted = await makePassword(password, parts[0]);

    if (!equal(submitted, parts[1])) {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const token = await createSession(user.id, env);

    return json({
      success: true,
      message: "Login berhasil.",
      user: { name: user.name, username: user.username }
    }, 200, { "Set-Cookie": setCookie(token) });
  }

  if (request.method === "GET" && path === "/api/me") {
    const user = await getCurrentUser(request, env);

    if (!user) {
      return json({ success: false, authenticated: false }, 401);
    }

    return json({
      success: true,
      authenticated: true,
      user: { name: user.name, username: user.username }
    });
  }

  if (request.method === "GET" && path === "/api/dashboard") {
    const user = await getCurrentUser(request, env);

    if (!user) {
      return json({ success: false, message: "Silakan login kembali." }, 401);
    }

    const stats = await getDashboardStats(env);

    return json({
      success: true,
      stats: {
        ordersToday: Number(stats.orders_today || 0),
        totalProducts: Number(stats.total_products || 0),
        totalStock: Number(stats.total_stock || 0),
        pendingShipments: Number(stats.pending_shipments || 0),
        revenueToday: Number(stats.revenue_today || 0)
      }
    });
  }

  if (request.method === "POST" && path === "/api/logout") {
    const token = getCookie(request, "__Host-capstify_session");

    if (token && /^[a-f0-9]{64}$/.test(token)) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(await digest(token)).run();
    }

    return json({ success: true }, 200, {
      "Set-Cookie": clearCookie()
    });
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
body{margin:0;background:#111116;color:#f1f0f5;font-family:Arial,sans-serif;min-height:100vh}
.hidden{display:none!important}
button,input{font:inherit}
button{cursor:pointer}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:420px;background:#1b1b22;border:1px solid #30303a;border-radius:20px;padding:28px}
.logo{width:50px;height:50px;background:#333044;border-radius:15px;display:grid;place-items:center;font-size:25px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 9px}
.sub{font-size:13px;color:#9998a8;line-height:1.6;margin:0 0 24px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input{width:100%;padding:14px;background:#121218;border:1px solid #393944;border-radius:11px;color:white;outline:none}
input:focus{border-color:#a28be5}
.primary{width:100%;padding:14px;margin-top:22px;border:0;border-radius:11px;background:#9b85d4;color:#17131f;font-weight:bold}
.primary:disabled{opacity:.6}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:#e9a0a0}
.app{display:flex;min-height:100vh}
.sidebar{width:235px;background:#19191f;border-right:1px solid #30303a;padding:24px 16px;flex-shrink:0}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 25px}
.brand-icon{width:40px;height:40px;background:#333044;border-radius:12px;display:grid;place-items:center;font-size:21px}
.brand strong{font-size:14px}
.brand small{display:block;color:#9998a8;font-size:10px;margin-top:4px}
.nav-title{font-size:10px;color:#777684;padding:12px 10px 9px;letter-spacing:1px}
.nav{width:100%;display:flex;align-items:center;gap:12px;text-align:left;padding:13px 12px;margin:3px 0;border:0;border-radius:10px;background:transparent;color:#aaa9b6;font-size:13px}
.nav.active{background:#302b3d;color:#e1d5ff}
.nav.disabled{opacity:.45;cursor:default}
.side-bottom{margin-top:35px;border-top:1px solid #30303a;padding-top:18px}
.main{flex:1;min-width:0;padding:30px}
.header{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:28px}
.header h1{font-size:24px}
.header p{font-size:12px;color:#9998a8;margin:7px 0 0}
.user-area{display:flex;align-items:center;gap:12px}
.avatar{width:38px;height:38px;border-radius:12px;background:#393348;display:grid;place-items:center}
.user-name{font-size:12px;color:#dedbe7}
.logout{border:1px solid #393944;background:#22222a;color:#d6d3df;padding:10px 13px;border-radius:9px;font-size:12px}
.section-title{font-size:14px;margin:0 0 14px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.stat{background:#1b1b22;border:1px solid #30303a;border-radius:15px;padding:19px;min-width:0}
.stat-icon{font-size:21px;margin-bottom:17px}
.stat-label{font-size:12px;color:#aaa8b6}
.stat-value{font-size:27px;font-weight:700;margin-top:9px;overflow-wrap:anywhere}
.stat-note{font-size:10px;color:#858392;margin-top:8px}
.revenue{margin-top:17px;background:#1b1b22;border:1px solid #30303a;border-radius:15px;padding:20px}
.revenue-label{font-size:12px;color:#aaa8b6}
.revenue-value{font-size:25px;font-weight:bold;margin-top:10px}
.bottom-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:17px}
.panel{background:#1b1b22;border:1px solid #30303a;border-radius:15px;padding:20px}
.panel h3{font-size:13px;margin:0 0 12px}
.panel p{font-size:12px;color:#9998a8;line-height:1.7;margin:0}
.status{display:inline-block;background:#26382f;color:#a7d5b8;padding:6px 9px;border-radius:20px;font-size:10px}
.footer{color:#777684;font-size:10px;margin-top:25px}
@media(max-width:900px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){
 .app{display:block}
 .sidebar{width:100%;padding:12px 15px;border-right:0;border-bottom:1px solid #30303a}
 .brand{padding:2px 5px 12px}
 .nav-title{display:none}
 .nav-list{display:flex;gap:6px;overflow-x:auto}
 .nav{white-space:nowrap;width:auto;padding:10px;font-size:11px}
 .side-bottom{display:none}
 .main{padding:22px 16px}
 .header{align-items:flex-start}
 .header h1{font-size:21px}
 .user-name{display:none}
 .stats{gap:10px}
 .stat{padding:15px}
 .stat-value{font-size:23px}
 .bottom-grid{grid-template-columns:1fr}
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
      <label>Nama kamu</label>
      <input id="setupName" maxlength="80" required placeholder="Nama administrator">
      <label>Username</label>
      <input id="setupUsername" maxlength="30" required placeholder="Buat username">
      <label>Password</label>
      <input id="setupPassword" type="password" minlength="8" maxlength="128" required placeholder="Minimal 8 karakter">
      <label>Konfirmasi password</label>
      <input id="setupConfirm" type="password" required placeholder="Ulangi password">
      <label>Kode setup rahasia</label>
      <input id="setupToken" type="password" required placeholder="SETUP_TOKEN">
      <button id="setupButton" class="primary">Buat Akun Administrator</button>
    </form>

    <form id="loginForm" class="hidden">
      <label>Username</label>
      <input id="loginUsername" required autocomplete="username" placeholder="Username">
      <label>Password</label>
      <input id="loginPassword" type="password" required autocomplete="current-password" placeholder="Password">
      <button id="loginButton" class="primary">Masuk ke Dashboard</button>
    </form>
    <div id="authMessage" class="message"></div>
  </div>
</div>

<div id="app" class="app hidden">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-icon">🧢</div>
      <div><strong>Capstify-Admin Z</strong><small>SALES MANAGEMENT</small></div>
    </div>

    <div class="nav-title">MENU UTAMA</div>
    <div class="nav-list">
      <button class="nav active">▦ &nbsp; Dashboard</button>
      <button class="nav disabled" disabled>▣ &nbsp; Produk</button>
      <button class="nav disabled" disabled>▤ &nbsp; Stok Barang</button>
      <button class="nav disabled" disabled>▧ &nbsp; Pesanan</button>
      <button class="nav disabled" disabled>⇢ &nbsp; Pengiriman</button>
      <button class="nav disabled" disabled>▥ &nbsp; Laporan</button>
    </div>

    <div class="side-bottom">
      <div class="nav-title">AKUN</div>
      <button class="nav disabled" disabled>⚙ &nbsp; Pengaturan</button>
    </div>
  </aside>

  <main class="main">
    <div class="header">
      <div>
        <h1>Dashboard</h1>
        <p>Ringkasan operasional Capstify-Admin Z</p>
      </div>
      <div class="user-area">
        <div class="avatar">👤</div>
        <span id="userName" class="user-name">Administrator</span>
        <button id="logoutButton" class="logout">Keluar</button>
      </div>
    </div>

    <h2 class="section-title">Ringkasan Hari Ini</h2>

    <div class="stats">
      <div class="stat">
        <div class="stat-icon">🛍️</div>
        <div class="stat-label">Total Pesanan</div>
        <div id="ordersToday" class="stat-value">–</div>
        <div class="stat-note">Pesanan hari ini</div>
      </div>
      <div class="stat">
        <div class="stat-icon">📦</div>
        <div class="stat-label">Total Produk</div>
        <div id="totalProducts" class="stat-value">–</div>
        <div class="stat-note">SKU terdaftar</div>
      </div>
      <div class="stat">
        <div class="stat-icon">🗃️</div>
        <div class="stat-label">Stok Barang</div>
        <div id="totalStock" class="stat-value">–</div>
        <div class="stat-note">Total unit stok</div>
      </div>
      <div class="stat">
        <div class="stat-icon">🚚</div>
        <div class="stat-label">Belum Dikirim</div>
        <div id="pendingShipments" class="stat-value">–</div>
        <div class="stat-note">Pesanan belum selesai dikirim</div>
      </div>
    </div>

    <div class="revenue">
      <div class="revenue-label">Omzet Pesanan Hari Ini</div>
      <div id="revenueToday" class="revenue-value">–</div>
    </div>

    <div class="bottom-grid">
      <div class="panel">
        <h3>Status Aplikasi</h3>
        <span class="status">● Database terhubung</span>
        <p style="margin-top:12px">Data ringkasan dibaca langsung dari database Capstify-Admin Z.</p>
      </div>
      <div class="panel">
        <h3>Pengembangan Berikutnya</h3>
        <p>Modul produk, stok, pesanan, pengiriman, dan laporan akan diaktifkan bertahap.</p>
      </div>
    </div>

    <div class="footer">Capstify-Admin Z · Private Workspace</div>
  </main>
</div>

<script>
const $ = id => document.getElementById(id);

async function api(path, data) {
  const response = await fetch(path, {
    method: data ? "POST" : "GET",
    credentials: "same-origin",
    headers: data ? {"Content-Type":"application/json"} : {},
    body: data ? JSON.stringify(data) : undefined
  });

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error("Respons server tidak valid.");
  }

  if (!response.ok) {
    throw new Error(result.message || "Terjadi kesalahan.");
  }

  return result;
}

function authMessage(text) {
  $("authMessage").textContent = text;
}

function showSetup() {
  $("authWrap").classList.remove("hidden");
  $("app").classList.add("hidden");
  $("setupForm").classList.remove("hidden");
  $("loginForm").classList.add("hidden");
  $("authTitle").textContent = "Buat Akun Pertama";
  $("authSubtitle").textContent = "Buat akun administrator pribadi kamu.";
}

function showLogin() {
  $("authWrap").classList.remove("hidden");
  $("app").classList.add("hidden");
  $("setupForm").classList.add("hidden");
  $("loginForm").classList.remove("hidden");
  $("authTitle").textContent = "Selamat Datang";
  $("authSubtitle").textContent = "Masuk ke workspace Capstify-Admin Z.";
}

function showApp(user) {
  $("authWrap").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("userName").textContent = user.name;
  loadDashboard();
}

function formatNumber(value) {
  return new Intl.NumberFormat("id-ID").format(value || 0);
}

function formatRupiah(value) {
  return new Intl.NumberFormat("id-ID", {
    style: "currency",
    currency: "IDR",
    maximumFractionDigits: 0
  }).format(value || 0);
}

async function loadDashboard() {
  try {
    const result = await api("/api/dashboard");
    const s = result.stats;

    $("ordersToday").textContent = formatNumb
