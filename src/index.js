
const SESSION_DAYS = 7;
const PBKDF2_ITERATIONS = 310000;

const encoder = new TextEncoder();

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

function randomBytes(length = 32) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function toHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  return new Uint8Array(
    hex.match(/.{1,2}/g).map(x => parseInt(x, 16))
  );
}

async function sha256(value) {
  const result = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(value)
  );
  return toHex(new Uint8Array(result));
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: fromHex(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return toHex(new Uint8Array(bits));
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;

  let result = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i++) {
    result |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }

  return result === 0;
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));

  return item ? item.substring(name.length + 1) : null;
}

function sessionCookie(token) {
  return `__Host-capstify_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearCookie() {
  return "__Host-capstify_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

function checkOrigin(request) {
  const origin = request.headers.get("Origin");
  return !origin || origin === new URL(request.url).origin;
}

async function createSession(userId, env) {
  const token = toHex(randomBytes(32));
  const tokenHash = await sha256(token);
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).bind(userId, tokenHash, expires).run();

  return token;
}

async function getSession(request, env) {
  const token = getCookie(request, "__Host-capstify_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const tokenHash = await sha256(token);

  const result = await env.DB.prepare(`
    SELECT users.id, users.username, users.name
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
    AND sessions.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, new Date().toISOString()).first();

  return result || null;
}

async function handleAPI(request, env, path) {
  if (request.method === "GET" && path === "/api/health") {
    return json({ success: true, app: "Capstify-Admin Z" });
  }

  if (request.method === "POST" && !checkOrigin(request)) {
    return json({ success: false, message: "Permintaan tidak valid." }, 403);
  }

  if (request.method === "POST" && path === "/api/setup") {
    if (!env.SETUP_TOKEN) {
      return json({ success: false, message: "Setup token belum dikonfigurasi." }, 500);
    }

    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    if (count.total > 0) {
      return json({ success: false, message: "Akun administrator sudah dibuat." }, 403);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Data tidak valid." }, 400);
    }

    const { setupToken, username, name, password } = body;

    if (!safeEqual(setupToken, env.SETUP_TOKEN)) {
      return json({ success: false, message: "Kode setup salah." }, 403);
    }

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_.-]{3,30}$/.test(username)
    ) {
      return json({ success: false, message: "Username harus 3–30 karakter, gunakan huruf, angka, titik, atau garis bawah." }, 400);
    }

    if (typeof password !== "string" || password.length < 8 || password.length > 128) {
      return json({ success: false, message: "Password harus minimal 8 karakter." }, 400);
    }

    if (typeof name !== "string" || !name.trim() || name.length > 80) {
      return json({ success: false, message: "Nama tidak valid." }, 400);
    }

    const salt = toHex(randomBytes(16));
    const passwordHash = await hashPassword(password, salt);

    try {
      const inserted = await env.DB.prepare(`
        INSERT INTO users (name, username, password_hash, role)
        VALUES (?, ?, ?, 'admin')
      `).bind(name.trim(), username, `${salt}:${passwordHash}`).run();

      const userId = inserted.meta.last_row_id;
      const token = await createSession(userId, env);

      return json(
        { success: true, message: "Akun berhasil dibuat." },
        201,
        { "Set-Cookie": sessionCookie(token) }
      );
    } catch {
      return json({ success: false, message: "Gagal membuat akun. Coba lagi." }, 400);
    }
  }

  if (request.method === "POST" && path === "/api/login") {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Data tidak valid." }, 400);
    }

    const { username, password } = body;

    if (typeof username !== "string" || typeof password !== "string") {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const user = await env.DB.prepare(`
      SELECT id, username, name, password_hash
      FROM users
      WHERE username = ?
      LIMIT 1
    `).bind(username).first();

    if (!user || !user.password_hash.includes(":")) {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const [salt, storedHash] = user.password_hash.split(":");
    const submittedHash = await hashPassword(password, salt);

    if (!safeEqual(submittedHash, storedHash)) {
      return json({ success: false, message: "Username atau password salah." }, 401);
    }

    const token = await createSession(user.id, env);

    return json(
      { success: true, message: "Login berhasil." },
      200,
      { "Set-Cookie": sessionCookie(token) }
    );
  }

  if (request.method === "GET" && path === "/api/me") {
    const user = await getSession(request, env);

    if (!user) {
      return json({ success: false, authenticated: false }, 401);
    }

    return json({
      success: true,
      authenticated: true,
      user: {
        name: user.name,
        username: user.username
      }
    });
  }

  if (request.method === "POST" && path === "/api/logout") {
    const token = getCookie(request, "__Host-capstify_session");

    if (token && /^[a-f0-9]{64}$/.test(token)) {
      const tokenHash = await sha256(token);
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(tokenHash).run();
    }

    return json(
      { success: true },
      200,
      { "Set-Cookie": clearCookie() }
    );
  }

  return json({ success: false, message: "Endpoint tidak ditemukan." }, 404);
}

const HTML = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#111116">
<title>Capstify-Admin Z</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#111116;color:#f1f0f5;font-family:Arial,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{width:100%;max-width:420px;background:#1b1b22;border:1px solid #30303a;border-radius:20px;padding:28px;box-shadow:0 15px 45px #0004}
.logo{width:48px;height:48px;background:#333044;border-radius:15px;display:grid;place-items:center;font-size:24px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 8px}
.sub{color:#9998a8;font-size:13px;line-height:1.6;margin-bottom:25px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input{width:100%;padding:14px;background:#121218;border:1px solid #393944;border-radius:11px;color:white;font-size:14px;outline:none}
input:focus{border-color:#a28be5}
button{width:100%;border:0;border-radius:11px;background:#9b85d4;color:#17131f;padding:14px;font-weight:bold;font-size:14px;margin-top:22px;cursor:pointer}
button:disabled{opacity:.6}
.message{font-size:13px;margin-top:15px;line-height:1.5;color:#e9a0a0}
.hidden{display:none!important}
.dashboard{width:100%;max-width:760px}
.top{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:25px}
.top h1{font-size:22px}
.top button{width:auto;margin:0;padding:11px 16px}
.welcome{background:#1b1b22;border:1px solid #30303a;border-radius:18px;padding:24px;margin-bottom:18px}
.welcome h2{font-size:20px;margin:0 0 8px}
.welcome p{font-size:13px;color:#9998a8;line-height:1.6;margin:0}
.tiles{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.tile{background:#1b1b22;border:1px solid #30303a;border-radius:15px;padding:19px}
.tile .emoji{font-size:23px;margin-bottom:12px}
.tile strong{display:block;font-size:14px}
.tile span{font-size:12px;color:#9998a8;display:block;margin-top:6px}
@media(max-width:420px){.card{padding:23px}.tiles{grid-template-columns:1fr 1fr}}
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
    <input id="setupToken" type="password" required autocomplete="off" placeholder="Masukkan SETUP_TOKEN">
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
    headers: data ? {"Content-Type":"application/json"} : {},
    credentials: "same-origin",
    body: data ? JSON.stringify(data) : undefined
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.message || "Terjadi kesalahan.");
  return result;
}

function showMessage(text) {
  message.textContent = text;
}

function showLogin() {
  auth.classList.remove("hidden");
  dashboard.classList.add("hidden");
  $("setupForm").classList.add("hidden");
  $("loginForm").classList.remove("hidden");
  $("heading").textContent = "Selamat Datang";
  $("subtitle").textContent = "Masuk ke workspace Capstify-Admin Z.";
}

function showSetup() {
  auth.classList.remove("hidden");
  dashboard.classList.add("hidden");
  $("loginForm").classList.add("hidden");
  $("setupForm").classList.remove("hidden");
  $("heading").textContent = "Buat Akun Pertama";
  $("subtitle").textContent = "Buat akun administrator pribadi kamu.";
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
  } catch {
    try {
      const response = await fetch("/api/health");
      const health = await response.json();
      if (!health.success) throw new Error();
      // Cek apakah akun administrator sudah ada melalui respons setup.
      const setupCheck = await fetch("/api/setup-status");
      if (setupCheck.ok) {
        const status = await setupCheck.json();
        status.setupRequired ? showSetup() : showLogin();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }
}

$("setupForm").addEventListener("submit", async event => {
  event.preventDefault();
  const password = $("newPassword").value;
  if (password !== $("confirmPassword").value) {
    showMessage("Konfirmasi password tidak sama.");
    return;
  }

  $("setupButton").disabled = true;
  showMessage("Sedang membuat akun...");

  try {
    await api("/api/setup", {
      name: $("name").value,
      username: $("newUsername").value,
      password,
      setupToken: $("setupToken").value
    });
    showDashboard({name: $("name").value});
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
    await api("/api/login", {
      username: $("username").value,
      password: $("password").value
    });
    const result = await api("/api/me");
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
    showLogin();
    $("password").value = "";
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
        if (url.pathname === "/api/setup-status" && request.method === "GET") {
          const count = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM users"
          ).first();

          return json({ setupRequired: count.total === 0 });
        }

        return await handleAPI(request, env, url.pathname);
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
      return json({ success: false, message: "Terjadi kesalahan server." }, 500);
    }
  }
};
  
