
const ITERATIONS = 310000;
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
  return new Uint8Array(
    hex.match(/.{2}/g).map(x => parseInt(x, 16))
  );
}

async function digest(value) {
  const result = await crypto.subtle.digest("SHA-256", enc.encode(value));
  return Array.from(new Uint8Array(result), b =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

async function makePassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: hexBytes(salt),
    iterations: ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  return Array.from(new Uint8Array(result), b =>
    b.toString(16).padStart(2, "0")
  ).join("");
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

function cookieValue(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function setCookie(token) {
  return `__Host-capstify_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

function removeCookie() {
  return "__Host-capstify_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

async function getUserCount(env) {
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

async function currentUser(request, env) {
  const token = cookieValue(request, "__Host-capstify_session");

  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const tokenHash = await digest(token);

  return await env.DB.prepare(`
    SELECT users.id, users.name, users.username
    FROM sessions
    INNER JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, new Date().toISOString()).first();
}

async function api(request, env, path) {
  if (request.method === "GET" && path === "/api/health") {
    const count = await getUserCount(env);
    return json({
      success: true,
      app: "Capstify-Admin Z",
      database: "connected",
      setupRequired: count === 0
    });
  }

  if (request.method === "GET" && path === "/api/setup-status") {
    return json({ setupRequired: await getUserCount(env) === 0 });
  }

  if (request.method === "POST" && !validOrigin(request)) {
    return json({ success: false, message: "Permintaan tidak valid." }, 403);
  }

  if (request.method === "POST" && path === "/api/setup") {
    if (!env.SETUP_TOKEN) {
      return json({
        success: false,
        message: "SETUP_TOKEN belum dikonfigurasi di Production."
      }, 500);
    }

    if (await getUserCount(env) > 0) {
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
    const setupToken = body.setupToken;

    if (!equal(setupToken, env.SETUP_TOKEN)) {
      return json({ success: false, message: "Kode setup salah." }, 403);
    }

    if (!name || name.length > 80) {
      return json({ success: false, message: "Nama tidak valid." }, 400);
    }

    if (!/^[a-z0-9_.-]{3,30}$/.test(username)) {
      return json({
        success: false,
        message: "Username harus 3–30 karakter dan hanya memakai huruf, angka, titik, atau garis bawah."
      }, 400);
    }

    if (typeof password !== "string" || password.length < 8 || password.length > 128) {
      return json({
        success: false,
        message: "Password harus minimal 8 karakter."
      }, 400);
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
        message: "Akun administrator berhasil dibuat. Silakan login."
      }, 201);
    } catch (error) {
      console.error("SETUP DATABASE ERROR:", error?.stack || error);

      return json({
        success: false,
        message: "Gagal menyimpan akun administrator.",
        detail: error?.message || String(error)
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

    if (typeof password !== "string" || !username) {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const user = await env.DB.prepare(`
      SELECT id, name, username, password_hash
      FROM users
      WHERE username = ?
      LIMIT 1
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
    const user = await currentUser(request, env);

    if (!user) {
      return json({ success: false, authenticated: false }, 401);
    }

    return json({
      success: true,
      authenticated: true,
      user: { name: user.name, username: user.username }
    });
  }

  if (request.method === "POST" && path === "/api/logout") {
    const token = cookieValue(request, "__Host-capstify_session");

    if (token && /^[a-f0-9]{64}$/.test(token)) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(await digest(token)).run();
    }

    return json({ success: true }, 200, {
      "Set-Cookie": removeCookie()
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
body{margin:0;min-height:100vh;padding:20px;background:#111116;color:#f1f0f5;font-family:Arial,sans-serif;display:flex;align-items:center;justify-content:center}
.hidden{display:none!important}
.card{width:100%;max-width:420px;padding:28px;background:#1b1b22;border:1px solid #30303a;border-radius:20px}
.logo{width:50px;height:50px;display:grid;place-items:center;background:#333044;border-radius:15px;font-size:25px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 9px}
.sub{font-size:13px;color:#9998a8;line-height:1.6;margin:0 0 24px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input{width:100%;padding:14px;background:#121218;border:1px solid #393944;border-radius:11px;color:white;font-size:14px;outline:none}
input:focus{border-color:#a28be5}
button{width:100%;padding:14px;margin-top:22px;border:0;border-radius:11px;background:#9b85d4;color:#17131f;font-weight:bold;font-size:14px;cursor:pointer}
button:disabled{opacity:.6}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:#e9a0a0;overflow-wrap:anywhere}
.dashboard{width:100%;max-width:760px}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:22px}
.top h1{font-size:21px}
.top button{width:auto;margin:0;padding:11px 16px}
.welcome{padding:24px;background:#1b1b22;border:1px solid #30303a;border-radius:18px;margin-bottom:16px}
.welcome h2{margin:0 0 8px;font-size:20px}
.welcome p{margin:0;color:#9998a8;font-size:13px;line-height:1.6}
.tiles{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.tile{padding:19px;background:#1b1b22;border:1px solid #30303a;border-radius:15px}
.emoji{font-size:23px;margin-bottom:12px}
.tile strong{display:block;font-size:14px}
.tile span{display:block;margin-top:6px;color:#9998a8;font-size:12px}
@media(max-width:400px){.card{padding:22px}}
</style>
</head>
<body>
<div id="auth" class="card">
  <div class="logo">🧢</div>
  <h1 id="heading">Capstify-Admin Z</h1>
  <p id="subtitle" class="sub">Sales Management System · Private Workspace</p>

  <form id="setupForm" class="hidden">
    <label>Nama kamu</label>
    <input id="name" maxlength="80" required placeholder="Nama administrator">
    <label>Username</label>
    <input id="newUsername" maxlength="30" required autocomplete="username" placeholder="Buat username">
    <label>Password</label>
    <input id="newPassword" type="password" minlength="8" maxlength="128" required autocomplete="new-password" placeholder="Minimal 8 karakter">
    <label>Konfirmasi password</label>
    <input id="confirmPassword" type="password" required placeholder="Ulangi password">
    <label>Kode setup rahasia</label>
    <input id="setupToken" type="password" required autocomplete="off" placeholder="SETUP_TOKEN">
    <button id="setupButton">Buat Akun Administrator</button>
  </form>

  <form id="loginForm" class="hidden">
    <label>Username</label>
    <input id="username" required autocomplete="username" placeholder="Username">
    <label>Password</label>
    <input id="password" type="password" required autocomplete="current-password" placeholder="Password">
    <button id="loginButton">Masuk ke Dashboard</button>
  </form>
  <div id="message" class="message"></div>
</div>

<div id="dashboard" class="dashboard hidden">
  <div class="top">
    <h1>🧢 Capstify-Admin Z</h1>
    <button id="logoutButton">Keluar</button>
  </div>
  <div class="welcome">
    <h2 id="welcomeName">Selamat datang!</h2>
    <p>Workspace pribadi untuk mengelola operasional penjualan dan persediaan barang.</p>
  </div>
  <div class="tiles">
    <div class="tile"><div class="emoji">📦</div><strong>Produk</strong><span>Kelola katalog produk</span></div>
    <div class="tile"><div class="emoji">🗃️</div><strong>Stok Barang</strong><span>Pantau persediaan</span></div>
    <div class="tile"><div class="emoji">🛍️</div><strong>Pesanan</strong><span>Kelola pesanan masuk</span></div>
    <div class="tile"><div class="emoji">📊</div><strong>Laporan</strong><span>Rekap penjualan</span></div>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
const auth = $("auth");
const dashboard = $("dashboard");
const message = $("message");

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
    throw new Error("Server mengirim respons yang tidak valid.");
  }

  if (!response.ok) {
    throw new Error(result.detail || result.message || "Terjadi kesalahan.");
  }

  return result;
}

function showMessage(value) {
  message.textContent = value;
}

function showSetup() {
  auth.classList.remove("hidden");
  dashboard.classList.add("hidden");
  $("setupForm").classList.remove("hidden");
  $("loginForm").classList.add("hidden");
  $("heading").textContent = "Buat Akun Pertama";
  $("subtitle").textContent = "Buat akun administrator pribadi kamu.";
}

function showLogin() {
  auth.classList.remove("hidden");
  dashboard.classList.add("hidden");
  $("setupForm").classList.add("hidden");
  $("loginForm").classList.remove("hidden");
  $("heading").textContent = "Selamat Datang";
  $("subtitle").textContent = "Masuk ke workspace Capstify-Admin Z.";
}

function showDashboard(user) {
  auth.classList.add("hidden");
  dashboard.classList.remove("hidden");
  $("welcomeName").textContent = "Halo, " + user.name + "!";
}

async function initialize() {
  try {
    const result = await api("/api/me");
    showDashboard(result.user);
    return;
  } catch {}

  try {
    const status = await api("/api/setup-status");
    if (status.setupRequired) {
      showSetup();
    } else {
      showLogin();
    }
  } catch (error) {
    showLogin();
    showMessage(error.message);
  }
}

$("setupForm").addEventListener("submit", async event => {
  event.preventDefault();

  if ($("newPassword").value !== $("confirmPassword").value) {
    showMessage("Konfirmasi password tidak sama.");
    return;
  }

  $("setupButton").disabled = true;
  showMessage("Sedang membuat akun...");

  try {
    const result = await api("/api/setup", {
      name: $("name").value,
      username: $("newUsername").value,
      password: $("newPassword").value,
      setupToken: $("setupToken").value
    });

    $("username").value = $("newUsername").value;
    $("newPassword").value = "";
    $("confirmPassword").value = "";
    $("setupToken").value = "";
    showLogin();
    showMessage(result.message + " Silakan login.");
  } catch (error) {
    showMessage(error.message);
  } finally {
    $("setupButton").disabled = false;
  }
});

$("loginForm").addEventListener("submit", async event => {
  event.preventDefault();
  $("loginButton").disabled = true;
  showMessage("Memeriksa akun...");

  try {
    const result = await api("/api/login", {
      username: $("username").value,
      password: $("password").value
    });

    showDashboard(result.user);
  } catch (error) {
    showMessage(error.message);
  } finally {
    $("loginButton").disabled = false;
  }
});

$("logoutButton").addEventListener("click", async () => {
  try {
    await api("/api/logout", {});
    $("password").value = "";
    showLogin();
    showMessage("Kamu sudah keluar.");
  } catch (error) {
    showMessage(error.message);
  }
});

initialize();
</script>
</body>
</html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname.startsWith("/api/")) {
        return await api(request, env, url.pathname);
      }

      if (request.method !== "GET") {
        return new Response("Method Not Allowed", { status: 405 });
      }

      return new Response(HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "strict-origin-when-cross-origin",
          "X-Frame-Options": "DENY"
        }
      });
    } catch (error) {
      console.error("CAPSTIFY SERVER ERROR:", error?.stack || error);

      return json({
        success: false,
        message: "Terjadi kesalahan server.",
        detail: error?.message || String(error)
      }, 500);
    }
  }
};
          
