const ITERATIONS = 100000;
const enc = new TextEncoder();
const SESSION_DAYS = 7;
let addonSchemaPromise = null;
let sessionSchemaPromise = null;
const BACKUP_TABLES = {
  products: ["id", "sku", "name", "variant", "price", "stock", "created_at"],
  orders: ["id", "order_number", "platform", "customer_name", "customer_phone", "shipping_address", "total_amount", "payment_status", "order_status", "created_at", "updated_at", "deleted_at", "deleted_by"],
  order_items: ["id", "order_id", "product_id", "sku", "product_name", "variant", "quantity", "unit_price", "subtotal"],
  shipments: ["id", "order_id", "courier", "tracking_number", "shipping_status", "shipped_at", "delivered_at", "notes", "created_at"],
  stock_movements: ["id", "product_id", "movement_type", "quantity", "reference", "notes", "created_at"],
  activity_logs: ["id", "user_id", "action", "entity_type", "entity_id", "description", "created_at"]
};


async function ensureAddonSchema(env) {
  if (!addonSchemaPromise) {
    addonSchemaPromise = (async () => {
      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS backup_jobs (
          id TEXT PRIMARY KEY,
          action TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          file_id TEXT,
          file_name TEXT,
          error TEXT,
          requested_by INTEGER,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
      `).run();

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS activity_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER,
          action TEXT NOT NULL,
          entity_type TEXT,
          entity_id TEXT,
          description TEXT,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
      `).run();
    })().catch(err => {
      addonSchemaPromise = null;
      throw err;
    });
  }

  return addonSchemaPromise;
}

async function ensureSessionSchema(env) {
  if (!sessionSchemaPromise) {
    sessionSchemaPromise = env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `).run().catch(err => {
      sessionSchemaPromise = null;
      throw err;
    });
  }

  return sessionSchemaPromise;
}

function backupTableColumns(table) {
  return BACKUP_TABLES[table] || null;
}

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
  return `capstify_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearCookie() {
  return "capstify_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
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
  await ensureSessionSchema(env);
  const token = cookie(request, "capstify_session");
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  return await env.DB.prepare(`
    SELECT users.id, users.name, users.username, users.role
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
    LIMIT 1
  `).bind(await digest(token), new Date().toISOString()).first();
}

async function createSession(userId, env) {
  await ensureSessionSchema(env);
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
       WHERE deleted_at IS NULL AND date(created_at) = date('now', '+7 hours')) AS orders_today,
      (SELECT COUNT(*) FROM products) AS total_products,
      (SELECT COALESCE(SUM(stock),0) FROM products) AS total_stock,
      (SELECT COUNT(*) FROM orders
       WHERE deleted_at IS NULL AND LOWER(COALESCE(order_status,'new'))
       NOT IN ('shipped','delivered','completed','cancelled')) AS pending,
      (SELECT COALESCE(SUM(total_amount),0) FROM orders
       WHERE deleted_at IS NULL AND date(created_at) = date('now', '+7 hours')) AS revenue
  `).first();
}

function validProduct(body) {
  const sku = typeof body.sku === "string" ? body.sku.trim().toUpperCase() : "";
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const variant = typeof body.variant === "string" ? body.variant.trim() : "";
  const price = Number(body.price);
  const stock = Number(body.stock);

  if (!sku || sku.length > 60) return { error: "Kode wajib diisi (maksimal 60 karakter)." };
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
    const token = cookie(request, "capstify_session");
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

  // Private service endpoints used only by the user's Google Apps Script.
  if (path.startsWith("/api/internal/backup/")) {
    const supplied = request.headers.get("X-Capstify-Backup-Token") || "";
    if (!env.BACKUP_API_TOKEN || !equal(supplied, env.BACKUP_API_TOKEN)) return json({ success: false, message: "Akses layanan backup ditolak." }, 403);
    await ensureAddonSchema(env);

    if (method === "POST" && path === "/api/internal/backup/queue") {
      const id = randomHex(16);
      await env.DB.prepare("INSERT INTO backup_jobs (id, action, status) VALUES (?, 'backup', 'pending')").bind(id).run();
      return json({ success: true, id });
    }
    if (method === "GET" && path === "/api/internal/backup/jobs") {
      const result = await env.DB.prepare("SELECT id, action, status, file_id, file_name, created_at FROM backup_jobs WHERE status IN ('pending','processing') ORDER BY created_at ASC LIMIT 5").all();
      return json({ success: true, jobs: result.results || [] });
    }
    if (method === "GET" && path === "/api/internal/backup/export") {
      const url = new URL(request.url), table = url.searchParams.get("table"), offset = Number(url.searchParams.get("offset") || 0);
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 100)));
      const columns = backupTableColumns(table);
      if (!columns || !Number.isSafeInteger(offset) || offset < 0) return json({ success: false, message: "Permintaan ekspor tidak valid." }, 400);
      const result = await env.DB.prepare(`SELECT ${columns.map(c => `\"${c}\"`).join(",")} FROM \"${table}\" ORDER BY id LIMIT ? OFFSET ?`).bind(limit, offset).all();
      return json({ success: true, table, offset, rows: result.results || [], count: (result.results || []).length });
    }
    if (method === "POST" && path === "/api/internal/backup/job-update") {
      const b = await readBody(request);
      if (!b || typeof b.id !== "string" || !["completed", "failed", "processing"].includes(b.status)) return json({ success: false, message: "Pembaruan pekerjaan tidak valid." }, 400);
      await env.DB.prepare("UPDATE backup_jobs SET status = ?, file_id = COALESCE(?, file_id), file_name = COALESCE(?, file_name), error = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(b.status, b.fileId || null, b.fileName || null, b.error || null, b.id).run();
      return json({ success: true });
    }
    if (method === "POST" && path === "/api/internal/backup/register") {
      const b = await readBody(request);
      if (!b || typeof b.fileId !== "string" || typeof b.fileName !== "string") return json({ success: false, message: "Metadata backup tidak valid." }, 400);
      const id = randomHex(16);
      await env.DB.prepare(`INSERT INTO backup_jobs (id, action, status, file_id, file_name) VALUES (?, 'backup', 'completed', ?, ?)`)
        .bind(id, b.fileId, b.fileName).run();
      return json({ success: true, id });
    }
    if (method === "POST" && path === "/api/internal/backup/restore-reset") {
      const b = await readBody(request);
      if (!b || typeof b.jobId !== "string") return json({ success: false, message: "Job pemulihan tidak valid." }, 400);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM activity_logs"),
        env.DB.prepare("DELETE FROM stock_movements"),
        env.DB.prepare("DELETE FROM shipments"),
        env.DB.prepare("DELETE FROM order_items"),
        env.DB.prepare("DELETE FROM orders"),
        env.DB.prepare("DELETE FROM products")
      ]);
      return json({ success: true });
    }
    if (method === "POST" && path === "/api/internal/backup/restore-import") {
      const b = await readBody(request), table = b?.table, columns = backupTableColumns(table), rows = b?.rows;
      if (!columns || !Array.isArray(rows) || rows.length > 40) return json({ success: false, message: "Potongan data pemulihan tidak valid." }, 400);
      if (!rows.length) return json({ success: true, imported: 0 });
      const statements = rows.map(row => {
        const values = columns.map(c => row[c] === undefined ? null : row[c]);
        const placeholders = columns.map(() => "?").join(",");
        return env.DB.prepare(`INSERT OR REPLACE INTO \"${table}\" (${columns.map(c => `\"${c}\"`).join(",")}) VALUES (${placeholders})`).bind(...values);
      });
      await env.DB.batch(statements);
      return json({ success: true, imported: rows.length });
    }
    if (method === "POST" && path === "/api/internal/backup/restore-finish") {
      const b = await readBody(request);
      if (!b || typeof b.jobId !== "string") return json({ success: false, message: "Job pemulihan tidak valid." }, 400);
      const job = await env.DB.prepare("SELECT requested_by, status FROM backup_jobs WHERE id = ?").bind(b.jobId).first();
      if (job?.status !== "completed") {
        await env.DB.batch([
          env.DB.prepare("UPDATE backup_jobs SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(b.jobId),
          env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'restore', 'backup', ?, 'Memulihkan data bisnis dari backup Google Drive')`).bind(job?.requested_by || null, b.jobId)
        ]);
      }
      return json({ success: true });
    }
    return json({ success: false, message: "Endpoint internal tidak ditemukan." }, 404);
  }
  if (method === "GET" && path === "/api/session-debug") {
    await ensureSessionSchema(env);

    const token = cookie(request, "capstify_session");
    const cookiePresent = !!token;
    const cookieFormatValid = !!token && /^[a-f0-9]{64}$/.test(token);

    let sessionFound = false;

    if (cookieFormatValid) {
      const row = await env.DB.prepare(`
        SELECT id FROM sessions
        WHERE token_hash = ? AND expires_at > ?
        LIMIT 1
      `).bind(
        await digest(token),
        new Date().toISOString()
      ).first();

      sessionFound = !!row;
    }

    return json({
      cookiePresent,
      cookieFormatValid,
      sessionFound
    });
        }
  const user = await currentUser(request, env);
  if (!user) {
    return json({ success: false, message: "Sesi login berakhir. Silakan login kembali." }, 401);
  }
  await ensureAddonSchema(env);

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
        statements.push(
          env.DB.prepare(`
            INSERT INTO stock_movements
              (product_id, movement_type, quantity, reference, notes)
            VALUES (?, 'in', ?, 'STOK AWAL', 'Stok awal saat produk dibuat')
          `).bind(id, p.stock)
        );
      }
      if (statements.length) await env.DB.batch(statements);
      return json({ success: true, message: "Produk berhasil ditambahkan." }, 201);
    } catch (e) {
      if (String(e).toLowerCase().includes("unique")) {
        return json({ success: false, message: "Kode sudah digunakan produk lain." }, 409);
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
          return json({ success: false, message: "Kode sudah digunakan produk lain." }, 409);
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

  if (method === "POST" && path === "/api/stock-set") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const id = Number(b.productId), target = Number(b.stock);
    const notes = typeof b.notes === "string" ? b.notes.trim().slice(0, 250) : "";
    if (!Number.isSafeInteger(id) || id < 1 || !Number.isSafeInteger(target) || target < 0 || target > 1000000000)
      return json({ success: false, message: "Produk atau jumlah stok tidak valid." }, 400);
    const product = await env.DB.prepare("SELECT id, sku, stock FROM products WHERE id = ?").bind(id).first();
    if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
    const oldStock = Number(product.stock), delta = target - oldStock;
    if (delta === 0) return json({ success: true, message: "Stok sudah sesuai. Tidak ada perubahan." });
    await env.DB.batch([
      env.DB.prepare("UPDATE products SET stock = ? WHERE id = ?").bind(target, id),
      env.DB.prepare(`INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes) VALUES (?, ?, ?, 'ATUR STOK', ?)`)
        .bind(id, delta > 0 ? "in" : "out", Math.abs(delta), notes || `Stok fisik disesuaikan dari ${oldStock} menjadi ${target}`),
      env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'stock_set', 'product', ?, ?)`)
        .bind(user.id, id, `Atur stok ${product.sku}: ${oldStock} menjadi ${target}`)
    ]);
    return json({ success: true, message: `Stok ${product.sku} berhasil diatur menjadi ${target}.` });
  }

  // APK: buat pesanan setelah paket diserahkan ke kurir
  if (method === "POST" && path === "/api/apk/complete-order") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);

    const orderNumber = String(b.orderNumber || "").trim().slice(0, 80);
    const platformInput = String(b.platform || "").trim();
    const platform = ({
      "Web": "Website",
      "Website": "Website",
      "TikTok": "TikTok Shop",
      "TikTok Shop": "TikTok Shop",
      "Shopee": "Shopee"
    })[platformInput];

    const productId = Number(b.productId);
    const quantity = Number(b.quantity);
    const customerName = String(b.customerName || "").trim().slice(0, 150);
    const customerPhone = String(b.customerPhone || "").trim().slice(0, 40);
    const shippingAddress = String(b.address || "").trim().slice(0, 1000);
    const courier = String(b.courier || "").trim().slice(0, 100);
    const trackingNumber = String(b.trackingNumber || "").trim().slice(0, 100);
    const payment = b.paymentStatus === "paid" ? "paid" : "unpaid";

    if (!orderNumber || !platform ||
        !Number.isSafeInteger(productId) || productId < 1 ||
        !Number.isSafeInteger(quantity) || quantity < 1 ||
        !customerName || !shippingAddress || !courier || !trackingNumber) {
      return json({
        success: false,
        message: "Lengkapi nomor pesanan, platform, produk, jumlah, penerima, alamat, kurir, dan nomor resi."
      }, 400);
    }

    const product = await env.DB.prepare(
      "SELECT id, sku, name, variant, price, stock FROM products WHERE id = ?"
    ).bind(productId).first();

    if (!product) {
      return json({ success: false, message: "Produk tidak ditemukan." }, 404);
    }

    if (Number(product.stock) < quantity) {
      return json({
        success: false,
        message: `Stok ${product.sku} tidak mencukupi. Stok tersedia: ${product.stock}.`
      }, 400);
    }

    const price = Number(product.price);
    const total = price * quantity;

    if (!Number.isSafeInteger(total) || total > 1000000000000) {
      return json({ success: false, message: "Total pesanan tidak valid." }, 400);
    }

    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO orders
            (order_number, platform, customer_name, customer_phone,
             shipping_address, total_amount, payment_status, order_status)
          VALUES (?, ?, ?, ?, ?, ?, ?, 'shipped')
        `).bind(
          orderNumber, platform, customerName, customerPhone,
          shippingAddress, total, payment
        ),

        env.DB.prepare(`
          UPDATE products
          SET stock = stock - ?
          WHERE id = ? AND stock >= ?
        `).bind(quantity, productId, quantity),

        env.DB.prepare(`
          INSERT INTO shipments
            (order_id, courier, tracking_number, shipping_status, shipped_at)
          VALUES (
            (SELECT id FROM orders WHERE order_number = ?),
            ?, ?, 'shipped', CURRENT_TIMESTAMP
          )
        `).bind(orderNumber, courier, trackingNumber),

        env.DB.prepare(`
          INSERT INTO order_items
            (order_id, product_id, sku, product_name, variant,
             quantity, unit_price, subtotal)
          VALUES (
            (SELECT id FROM orders WHERE order_number = ?),
            ?, ?, ?, ?, ?, ?, ?
          )
        `).bind(
          orderNumber, productId, product.sku, product.name,
          product.variant || "", quantity, price, total
        ),

        env.DB.prepare(`
          INSERT INTO stock_movements
            (product_id, movement_type, quantity, reference, notes)
          VALUES (?, 'out', ?, ?, ?)
        `).bind(
          productId, quantity, orderNumber,
          `Stok keluar melalui Capstify-Admin Z untuk pesanan ${orderNumber}`
        ),

        env.DB.prepare(`
          INSERT INTO activity_logs
            (user_id, action, entity_type, entity_id, description)
          VALUES (
            ?, 'create', 'order',
            (SELECT id FROM orders WHERE order_number = ?),
            ?
          )
        `).bind(
          user.id, orderNumber,
          `Pesanan ${orderNumber} dibuat melalui APK dan diserahkan ke kurir`
        )
      ]);

      return json({
        success: true,
        message: "Pesanan berhasil dikirim ke website.",
        orderNumber
      }, 201);

    } catch (e) {
      if (String(e).toLowerCase().includes("unique")) {
        return json({
          success: false,
          message: "Nomor pesanan sudah pernah digunakan."
        }, 409);
      }

      console.error(e);
      return json({
        success: false,
        message: "Gagal menyimpan pesanan ke website."
      }, 500);
    }
  }

  if (method === "GET" && path === "/api/orders") {
    const result = await env.DB.prepare(`
      SELECT o.id, o.order_number, o.platform, o.total_amount,
             o.payment_status, o.order_status, o.created_at, sh.tracking_number,
             (SELECT COUNT(*) FROM order_items oi WHERE oi.order_id = o.id) AS item_count
      FROM orders o LEFT JOIN shipments sh ON sh.order_id = o.id WHERE o.deleted_at IS NULL ORDER BY o.id DESC LIMIT 300
    `).all();
    return json({ success: true, orders: result.results || [] });
  }

  if (method === "POST" && path === "/api/orders") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const orderNumber = typeof b.orderNumber === "string" ? b.orderNumber.trim().slice(0, 80) : "";
    const platform = typeof b.platform === "string" ? b.platform.trim() : "";
    const trackingNumber = typeof b.trackingNumber === "string" ? b.trackingNumber.trim().slice(0, 100) : "";
    const payment = typeof b.paymentStatus === "string" ? b.paymentStatus : "unpaid";
    const items = Array.isArray(b.items) ? b.items : [];
    if (!orderNumber || !["Website", "TikTok Shop", "Shopee"].includes(platform) || !items.length || items.length > 30 || !["unpaid", "paid"].includes(payment))
      return json({ success: false, message: "Nomor pesanan, platform, pembayaran, dan minimal satu produk wajib diisi." }, 400);
    let total = 0; const normalized = [];
    for (const item of items) {
      const productId = Number(item.productId), qty = Number(item.quantity);
      if (!Number.isSafeInteger(productId) || productId < 1 || !Number.isSafeInteger(qty) || qty < 1 || qty > 100000) return json({ success: false, message: "Produk atau jumlah item tidak valid." }, 400);
      const product = await env.DB.prepare("SELECT id, sku, name, variant, price FROM products WHERE id = ?").bind(productId).first();
      if (!product) return json({ success: false, message: "Salah satu produk tidak ditemukan." }, 404);
      const price = Number(product.price), subtotal = price * qty;
      total += subtotal;
      normalized.push({ product, qty, price, subtotal });
    }
    if (!Number.isSafeInteger(total) || total > 1000000000000) return json({ success: false, message: "Total pesanan tidak valid." }, 400);
    try {
      const created = await env.DB.prepare(`INSERT INTO orders (order_number, platform, customer_name, total_amount, payment_status, order_status) VALUES (?, ?, '', ?, ?, 'new')`)
        .bind(orderNumber, platform, total, payment).run();
      const orderId = Number(created.meta?.last_row_id || 0);
      const statements = [env.DB.prepare(`INSERT INTO shipments (order_id, tracking_number, shipping_status) VALUES (?, ?, 'pending')`).bind(orderId, trackingNumber || null), ...normalized.map(x => env.DB.prepare(`INSERT INTO order_items (order_id, product_id, sku, product_name, variant, quantity, unit_price, subtotal) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(orderId, x.product.id, x.product.sku, x.product.name, x.product.variant || "", x.qty, x.price, x.subtotal))];
      statements.push(env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'create', 'order', ?, ?)`)
        .bind(user.id, orderId, `Mencatat pesanan ${orderNumber} dari ${platform}`));
      await env.DB.batch(statements);
      return json({ success: true, message: "Pesanan berhasil dicatat. Stok belum berubah sampai pesanan diproses." }, 201);
    } catch (e) {
      if (String(e).toLowerCase().includes("unique")) return json({ success: false, message: "Nomor pesanan sudah pernah digunakan." }, 409);
      console.error(e); return json({ success: false, message: "Gagal menyimpan pesanan." }, 500);
    }
  }

  const orderStatusMatch = path.match(/^\/api\/orders\/(\d+)\/status$/);
  if (method === "POST" && orderStatusMatch) {
    const orderId = Number(orderStatusMatch[1]), b = await readBody(request);
    const nextStatus = b?.status;
    if (!Number.isSafeInteger(orderId) || orderId < 1 || !["processing", "shipped", "delivered", "cancelled"].includes(nextStatus))
      return json({ success: false, message: "Status pesanan tidak valid." }, 400);
    const order = await env.DB.prepare("SELECT id, order_number, order_status, deleted_at FROM orders WHERE id = ?").bind(orderId).first();
    if (!order || order.deleted_at) return json({ success: false, message: "Pesanan tidak ditemukan atau berada di Tempat Sampah." }, 404);
    const oldStatus = String(order.order_status || "new").toLowerCase();
    if (oldStatus === nextStatus) return json({ success: true, message: "Status pesanan tidak berubah." });
    if (["cancelled", "delivered"].includes(oldStatus)) return json({ success: false, message: "Pesanan yang sudah dibatalkan atau selesai tidak dapat diubah." }, 400);
    const items = await env.DB.prepare("SELECT product_id, sku, quantity FROM order_items WHERE order_id = ?").bind(orderId).all();
    const rows = items.results || [];
    const stockMap = new Map();
    for (const item of rows) {
      const key = Number(item.product_id);
      const existing = stockMap.get(key) || { product_id: key, sku: item.sku, quantity: 0 };
      existing.quantity += Number(item.quantity);
      stockMap.set(key, existing);
    }
    const stockRows = Array.from(stockMap.values());
    const wasProcessed = ["processing", "shipped"].includes(oldStatus);
    const willProcess = ["processing", "shipped", "delivered"].includes(nextStatus);
    const statements = [];
    if (!wasProcessed && willProcess) {
      for (const item of stockRows) {
        const product = await env.DB.prepare("SELECT stock FROM products WHERE id = ?").bind(item.product_id).first();
        if (!product || Number(product.stock) < Number(item.quantity)) return json({ success: false, message: `Stok ${item.sku} tidak mencukupi untuk memproses pesanan.` }, 400);
      }
      for (const item of stockRows) {
        statements.push(env.DB.prepare("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?").bind(item.quantity, item.product_id, item.quantity));
        statements.push(env.DB.prepare(`INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes) VALUES (?, 'out', ?, ?, ?)`)
          .bind(item.product_id, item.quantity, order.order_number, `Stok keluar untuk pesanan ${order.order_number}`));
      }
    }
    if (wasProcessed && nextStatus === "cancelled") {
      for (const item of rows) {
        statements.push(env.DB.prepare("UPDATE products SET stock = stock + ? WHERE id = ?").bind(item.quantity, item.product_id));
        statements.push(env.DB.prepare(`INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes) VALUES (?, 'in', ?, ?, ?)`)
          .bind(item.product_id, item.quantity, order.order_number, `Pengembalian stok pesanan ${order.order_number} dibatalkan`));
      }
    }
    statements.push(env.DB.prepare("UPDATE orders SET order_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(nextStatus, orderId));
    statements.push(env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'update_status', 'order', ?, ?)`)
      .bind(user.id, orderId, `Status pesanan ${order.order_number}: ${oldStatus} menjadi ${nextStatus}`));
    await env.DB.batch(statements);
    return json({ success: true, message: nextStatus === "cancelled" && wasProcessed ? "Pesanan dibatalkan dan stok dikembalikan." : "Status pesanan diperbarui." });
  }

  if (method === "GET" && path === "/api/orders/trash") {
    const result = await env.DB.prepare(`
      SELECT o.id, o.order_number, o.platform, o.total_amount, o.order_status,
             o.created_at, o.deleted_at, sh.tracking_number
      FROM orders o LEFT JOIN shipments sh ON sh.order_id = o.id
      WHERE o.deleted_at IS NOT NULL ORDER BY o.deleted_at DESC LIMIT 300
    `).all();
    return json({ success: true, orders: result.results || [] });
  }

  const trashMatch = path.match(/^\/api\/orders\/(\d+)\/(trash|restore|permanent)$/);
  if (trashMatch) {
    const orderId = Number(trashMatch[1]), action = trashMatch[2];
    if (!Number.isSafeInteger(orderId) || orderId < 1) return json({ success: false, message: "ID pesanan tidak valid." }, 400);
    const order = await env.DB.prepare("SELECT id, order_number, deleted_at FROM orders WHERE id = ?").bind(orderId).first();
    if (!order) return json({ success: false, message: "Pesanan tidak ditemukan." }, 404);
    if (action === "trash" && method === "POST") {
      if (order.deleted_at) return json({ success: false, message: "Pesanan sudah berada di Tempat Sampah." }, 409);
      await env.DB.batch([
        env.DB.prepare("UPDATE orders SET deleted_at = CURRENT_TIMESTAMP, deleted_by = ? WHERE id = ? AND deleted_at IS NULL").bind(user.id, orderId),
        env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'trash', 'order', ?, ?)`)
          .bind(user.id, orderId, `Memindahkan pesanan ${order.order_number} ke Tempat Sampah`)
      ]);
      return json({ success: true, message: "Pesanan dipindahkan ke Tempat Sampah. Stok tidak berubah." });
    }
    if (action === "restore" && method === "POST") {
      if (!order.deleted_at) return json({ success: false, message: "Pesanan tidak berada di Tempat Sampah." }, 409);
      await env.DB.batch([
        env.DB.prepare("UPDATE orders SET deleted_at = NULL, deleted_by = NULL WHERE id = ? AND deleted_at IS NOT NULL").bind(orderId),
        env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'restore', 'order', ?, ?)`)
               .bind(user.id, orderId, `Memulihkan pesanan ${order.order_number} dari Tempat Sampah`)
      ]);
      return json({ success: true, message: "Pesanan berhasil dipulihkan. Stok tidak berubah." });
    }
    if (action === "permanent" && method === "DELETE") {
      if (String(user.role || "").toLowerCase() !== "admin") return json({ success: false, message: "Hanya administrator yang boleh menghapus permanen." }, 403);
      const b = await readBody(request);
      if (!b || b.confirmation !== "HAPUS PERMANEN" || typeof b.password !== "string" || b.password.length < 8 || b.password.length > 128) return json({ success: false, message: "Konfirmasi dan password admin wajib diisi dengan benar." }, 400);
      const account = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ?").bind(user.id).first();
      const parts = String(account?.password_hash || "").split(":");
      if (parts.length !== 2 || !/^[a-f0-9]{32}$/.test(parts[0]) || !equal(await makePassword(b.password, parts[0]), parts[1]))
        return json({ success: false, message: "Password admin salah." }, 403);
      if (!order.deleted_at) return json({ success: false, message: "Pindahkan pesanan ke Tempat Sampah terlebih dahulu." }, 409);
      await env.DB.batch([
        env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description) VALUES (?, 'permanent_delete', 'order', ?, ?)`)
          .bind(user.id, orderId, `Menghapus permanen pesanan ${order.order_number}`),
        env.DB.prepare("DELETE FROM shipments WHERE order_id = ?").bind(orderId),
        env.DB.prepare("DELETE FROM order_items WHERE order_id = ?").bind(orderId),
        env.DB.prepare("DELETE FROM orders WHERE id = ? AND deleted_at IS NOT NULL").bind(orderId)
      ]);
      return json({ success: true, message: "Pesanan dihapus permanen." });
    }
    }
        if (method === "GET" && path === "/api/backups") {
    const result = await env.DB.prepare(`SELECT id, action, status, file_id, file_name, error, created_at, updated_at
      FROM backup_jobs WHERE action IN ('backup','restore') ORDER BY created_at DESC LIMIT 30`).all();
    return json({ success: true, jobs: result.results || [] });
  }

  if (method === "POST" && path === "/api/backups/request") {
    const id = randomHex(16);
    await env.DB.prepare(`INSERT INTO backup_jobs (id, action, status, requested_by) VALUES (?, 'backup', 'pending', ?)`)
      .bind(id, user.id).run();
    return json({ success: true, jobId: id, message: "Permintaan backup dibuat. Google Apps Script akan memprosesnya otomatis." }, 202);
  }

  if (method === "POST" && path === "/api/backups/restore") {
    if (String(user.role || "").toLowerCase() !== "admin") return json({ success: false, message: "Hanya administrator yang boleh memulihkan backup." }, 403);
    const b = await readBody(request);
    if (!b || typeof b.fileId !== "string" || !b.fileId || typeof b.password !== "string" || b.password.length < 8 || b.password.length > 128 || b.confirmation !== "PULIHKAN DATA")
      return json({ success: false, message: "File backup, password admin, dan konfirmasi wajib diisi." }, 400);
    const account = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ?").bind(user.id).first();
    const parts = String(account?.password_hash || "").split(":");
    if (parts.length !== 2 || !/^[a-f0-9]{32}$/.test(parts[0]) || !equal(await makePassword(b.password, parts[0]), parts[1]))
      return json({ success: false, message: "Password admin salah." }, 403);
    const id = randomHex(16);
    await env.DB.prepare(`INSERT INTO backup_jobs (id, action, status, file_id, requested_by) VALUES (?, 'restore', 'pending', ?, ?)`)
      .bind(id, b.fileId, user.id).run();
    return json({ success: true, jobId: id, message: "Permintaan pemulihan dibuat. Sebelum memulihkan, sistem akan membuat backup pengaman otomatis." }, 202);
  }

  if (method === "GET" && path === "/api/reports") {
    const url = new URL(request.url), from = url.searchParams.get("from"), to = url.searchParams.get("to");
    if (!from || !to || !/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || from > to)
      return json({ success: false, message: "Rentang tanggal laporan tidak valid." }, 400);
    const result = await env.DB.prepare(`SELECT o.order_number, o.created_at, o.platform, o.total_amount, sh.tracking_number, oi.sku, oi.product_name, oi.variant, oi.quantity, oi.unit_price, oi.subtotal FROM orders o LEFT JOIN order_items oi ON oi.order_id = o.id LEFT JOIN shipments sh ON sh.order_id = o.id WHERE o.deleted_at IS NULL AND date(o.created_at, '+7 hours') BETWEEN ? AND ? ORDER BY o.created_at DESC, o.id DESC`).bind(from, to).all();
    const rows = result.results || [];
    const summary = await env.DB.prepare(`SELECT COUNT(*) AS order_count, COALESCE(SUM(total_amount),0) AS revenue FROM orders WHERE deleted_at IS NULL AND date(created_at, '+7 hours') BETWEEN ? AND ? AND LOWER(COALESCE(order_status,'')) != 'cancelled'`).bind(from, to).first();
    return json({ success: true, from, to, summary: { orderCount: Number(summary?.order_count || 0), revenue: Number(summary?.revenue || 0) }, rows });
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

  if (method === "DELETE" && path === "/api/stock-movements") {
    const b = await readBody(request);
    const ids = Array.isArray(b?.ids) ? [...new Set(b.ids.map(Number))] : [];
    if (!ids.length || ids.length > 200 || ids.some(id => !Number.isSafeInteger(id) || id < 1))
      return json({ success: false, message: "Pilihan riwayat stok tidak valid." }, 400);
    const statements = ids.map(id => env.DB.prepare("DELETE FROM stock_movements WHERE id = ?").bind(id));
    statements.push(env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, description) VALUES (?, 'delete', 'stock_movement', ?)`).bind(user.id, `Menghapus ${ids.length} riwayat pergerakan stok`));
    await env.DB.batch(statements);
    return json({ success: true, message: `${ids.length} riwayat stok berhasil dihapus. Stok produk tidak berubah.` });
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
:root{color-scheme:dark;--bg:#090a0e;--panel:#171a22;--line:#343b4b;--muted:#b4bdcc;--text:#fffdf7;--accent:#b7f34a;--accent2:#29351c;--danger:#ff7777}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at 10% 0%,#171d2b 0,#090a0e 42%);color:var(--text);font-family:Arial,sans-serif}
.hidden{display:none!important}
button,input,select,textarea{font:inherit}
button{cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.auth-card{width:100%;max-width:420px;background:var(--panel);border:2px solid #41495b;border-radius:24px;padding:28px;box-shadow:7px 7px 0 #050609}
.logo,.brand-icon{background:#28351d;border:2px solid #b7f34a;border-radius:16px;display:grid;place-items:center}
.logo{width:50px;height:50px;font-size:25px;margin-bottom:22px}
h1{font-size:23px;margin:0 0 9px}
.sub{font-size:13px;color:var(--muted);line-height:1.6;margin:0 0 24px}
label{display:block;font-size:12px;color:#c4c2ce;margin:15px 0 8px}
input,select,textarea{width:100%;padding:13px;background:#121218;border:1px solid #393944;border-radius:10px;color:white;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--accent)}
.primary{padding:12px 16px;border:2px solid #d4ff83;border-radius:13px;background:var(--accent);color:#10150a;font-weight:900;box-shadow:3px 3px 0 #050609}
.full{width:100%;margin-top:22px}
.secondary,.logout{border:1px solid #393944;background:#22222a;color:#d6d3df;padding:10px 13px;border-radius:9px;font-size:12px}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:var(--danger);min-height:18px}
.app{display:block;min-height:100vh}
.sidebar{display:none}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 25px}
.brand-icon{width:40px;height:40px;font-size:21px}
.brand strong{font-size:14px}.brand small{display:block;color:var(--muted);font-size:10px;margin-top:4px}
.nav-title{font-size:10px;color:#777684;padding:12px 10px 9px;letter-spacing:1px}
.nav{width:100%;display:flex;gap:10px;text-align:left;padding:13px 12px;margin:3px 0;border:0;border-radius:10px;background:transparent;color:#aaa9b6;font-size:13px}
.nav.active{background:var(--accent2);color:#e3ffb7}
.main{min-width:0;padding:28px;max-width:1600px;margin:0 auto}
.header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:28px;padding:16px 18px;background:#151923;border:2px solid #394355;border-radius:20px;box-shadow:5px 5px 0 #050609}
.header h1{font-size:23px}.header p{font-size:12px;color:var(--muted);margin:7px 0 0}
.user-area{display:flex;align-items:center;gap:12px;position:relative}.user-name{font-size:12px;color:#dedbe7}.menu-trigger{width:44px;height:44px;border:2px solid #b7f34a;border-radius:14px;background:#26331b;color:#d9ff9c;font-size:22px;font-weight:bold;box-shadow:3px 3px 0 #050609}.menu-popup{position:absolute;right:0;top:54px;width:230px;padding:10px;background:#171a22;border:2px solid #465064;border-radius:17px;box-shadow:6px 6px 0 #050609;z-index:10}.menu-popup .nav{margin:3px 0;border:1px solid transparent;border-radius:12px;color:#f3f5fa}.menu-popup .nav:hover,.menu-popup .nav.active{background:#29351c;border-color:#b7f34a;color:#e3ffb7}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px}
.stat,.panel{background:var(--panel);border:2px solid #343c4c;border-radius:19px;padding:18px;box-shadow:4px 4px 0 #050609}
.stat-icon{font-size:21px;margin-bottom:15px}.stat-label{font-size:12px;color:#aaa8b6}
.stat-value{font-size:25px;font-weight:bold;margin-top:9px;overflow-wrap:anywhere}
.stat-note{font-size:10px;color:#858392;margin-top:8px}
.revenue{margin-top:15px;background:#202a1a;border:2px solid #91c83b;border-radius:19px;padding:19px;box-shadow:4px 4px 0 #050609}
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
.modal{width:100%;max-width:480px;max-height:90vh;overflow:auto;background:#171a22;border:2px solid #465064;border-radius:22px;padding:23px;box-shadow:7px 7px 0 #050609}
.modal h2{font-size:18px;margin:0 0 17px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.modal-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:22px}
.notice{font-size:12px;margin-top:12px;color:var(--danger);line-height:1.5;min-height:18px}
.toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:20;background:#302b3d;border:1px solid #51476a;padding:12px 17px;border-radius:12px;font-size:13px;box-shadow:0 8px 30px #0008;max-width:90vw}
@media(max-width:900px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){
 .app{display:block}.main{padding:16px 12px}.menu-popup{width:min(230px,calc(100vw - 28px))}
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
 <main class="main">
  <header class="header">
   <div><h1 id="pageTitle">Dashboard</h1><p id="pageSubtitle">Ringkasan aktivitas operasional</p></div>
   <div class="user-area"><span id="userName" class="user-name"></span><button id="menuTrigger" class="menu-trigger" type="button" aria-label="Buka menu" aria-expanded="false">☰</button><div id="menuPopup" class="menu-popup hidden"><button class="nav active" data-page="dashboard">🏠 Dashboard</button><button class="nav" data-page="products">🧢 Produk & Kode</button><button class="nav" data-page="stock">📦 Atur Stok</button><button class="nav" data-page="orders">🧾 Pesanan</button><button class="nav" data-page="trash">🗑️ Tempat Sampah</button><button class="nav" data-page="reports">📊 Rekap Penjualan</button><button class="nav" data-page="backups">☁️ Backup Data</button><button id="logoutButton" class="logout" type="button" style="width:100%;margin-top:7px">Keluar</button></div></div>
  </header>

  <section id="dashboardPage">
   <div class="stats">
    <div class="stat"><div class="stat-icon">🧾</div><div class="stat-label">Pesanan Hari Ini</div><div id="ordersToday" class="stat-value">—</div><div class="stat-note">Data pesanan masuk hari ini</div></div>
    <div class="stat"><div class="stat-icon">🧢</div><div class="stat-label">Total Produk</div><div id="totalProducts" class="stat-value">—</div><div class="stat-note">Jumlah kode produk terdaftar</div></div>
    <div class="stat"><div class="stat-icon">📦</div><div class="stat-label">Total Stok</div><div id="totalStock" class="stat-value">—</div><div class="stat-note">Akumulasi stok produk</div></div>
    <div class="stat"><div class="stat-icon">🚚</div><div class="stat-label">Pesanan Diproses</div><div id="pendingShipments" class="stat-value">—</div><div class="stat-note">Belum selesai / dibatalkan</div></div>
   </div>
   <div class="revenue"><div class="revenue-label">Omzet Hari Ini</div><div id="revenueToday" class="revenue-value">Rp0</div></div>
   <div class="bottom-grid">
    <div class="panel"><h3>Status Sistem</h3><p><span class="status">● Database terhubung</span><br><br>Data tersimpan di Cloudflare D1. Gunakan menu Produk & Kode untuk mengelola katalog dan stok.</p></div>
    <div class="panel"><h3>Catatan Operasional</h3><p>Pastikan kode dan varian produk sudah benar sebelum mencatat pesanan. Perubahan stok akan masuk ke riwayat pergerakan stok.</p></div>
   </div>
    </section>

  <section id="productsPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Produk</h2><p class="muted">Kelola kode, varian, harga, dan stok fisik.</p></div><button id="addProductButton" class="primary" type="button">＋ Tambah Produk</button></div>
   <div class="toolbar"><input id="productSearch" type="search" placeholder="Cari kode, nama, atau varian..."><button id="refreshProducts" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Kode</th><th>Nama Produk</th><th>Varian</th><th>Harga</th><th>Stok</th><th>Aksi</th></tr></thead><tbody id="productsBody"><tr><td colspan="6" class="empty">Memuat produk...</td></tr></tbody></table></div>
  </section>

  <section id="stockPage" class="hidden">
   <div class="section-head"><div><h2>Pergerakan Stok</h2><p class="muted">Riwayat stok masuk dan keluar.</p></div><div><button id="adjustStockButton" class="secondary" type="button">＋ Stok Masuk/Keluar</button> <button id="setStockButton" class="primary" type="button">⚙ Atur Stok Fisik</button></div></div>
   <div class="toolbar"><button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Waktu</th><th>Kode</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr></thead><tbody id="stockBody"><tr><td colspan="7" class="empty">Memuat riwayat...</td></tr></tbody></table></div>
  </section>

  <section id="ordersPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Pesanan</h2><p class="muted">Catat pesanan dari tiga platform dan proses saat siap.</p></div><button id="addOrderButton" class="primary" type="button">＋ Catat Pesanan</button></div>
   <div class="toolbar"><button id="refreshOrders" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Nomor</th><th>Tanggal</th><th>Platform</th><th>No. Resi</th><th>Total</th><th>Status</th><th>Aksi</th></tr></thead><tbody id="ordersBody"><tr><td colspan="7" class="empty">Memuat pesanan...</td></tr></tbody></table></div>
  </section>

  <section id="trashPage" class="hidden">
   <div class="section-head"><div><h2>Tempat Sampah Pesanan</h2><p class="muted">Pesanan yang dipindahkan ke sini tidak dihitung dalam rekap. Stok tidak berubah.</p></div><button id="refreshTrash" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>No. Pesanan</th><th>Tanggal</th><th>Platform</th><th>Total</th><th>Dihapus</th><th>Aksi</th></tr></thead><tbody id="trashBody"><tr><td colspan="6" class="empty">Memuat...</td></tr></tbody></table></div>
  </section>

  <section id="backupsPage" class="hidden">
   <div class="section-head"><div><h2>Backup Google Drive</h2><p class="muted">Backup otomatis setiap hari pukul 02.00 WIB dan bisa dibuat manual kapan saja.</p></div><button id="refreshBackups" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="panel" style="margin-bottom:15px"><h3>Cadangkan Data Sekarang</h3><p>Salinan data bisnis akan disimpan sebagai file baru di folder Google Drive Capstify Backup. File backup sebelumnya tidak ditimpa.</p><button id="createBackup" class="primary" type="button" style="margin-top:15px;width:100%">☁️ Backup Sekarang</button><div id="backupNotice" class="muted" style="margin-top:12px"></div></div>
   <div class="panel"><h3>Riwayat Backup & Pemulihan</h3><p style="margin-bottom:12px">Pemulihan akan mengganti data bisnis dengan isi backup yang dipilih. Akun admin dan sesi login tidak disentuh. Sistem membuat backup pengaman sebelum pemulihan.</p><div class="table-wrap"><table><thead><tr><th>Nama File</th><th>Jenis</th><th>Status</th><th>Waktu</th><th>Aksi</th></tr></thead><tbody id="backupsBody"><tr><td colspan="5" class="empty">Memuat backup...</td></tr></tbody></table></div></div>
  </section>

  <section id="reportsPage" class="hidden">
   <div class="section-head"><div><h2>Rekap Penjualan</h2><p class="muted">Unduh laporan berdasarkan periode.</p></div></div>
   <div class="panel">
    <label>Jenis Rekap</label><select id="reportPeriod"><option value="daily">Harian</option><option value="weekly">Mingguan</option><option value="monthly">Bulanan</option></select>
    <div class="form-grid"><div><label>Tanggal / Bulan Acuan</label><input id="reportDate" type="date"></div><div><label>Format Unduhan</label><select id="reportFormat"><option value="xlsx">Excel (.xlsx)</option><option value="pdf">PDF (.pdf)</option><option value="jpg">Gambar (.jpg)</option></select></div></div>
    <button id="downloadReport" class="primary" type="button" style="width:100%;margin-top:14px">⬇ Download Rekap</button>
    <p class="muted" id="reportRange" style="margin-top:12px">Pilih periode laporan.</p><div id="reportSummary" class="muted" style="margin-top:12px"></div>
   </div>
  </section>
 </main>
</div>

<div id="permanentDeleteModal" class="modal-bg hidden">
 <div class="modal"><h2>Hapus Pesanan Permanen</h2><p class="muted">Tindakan ini tidak dapat dibatalkan. Stok tidak akan diubah.</p><label>Password Administrator</label><input id="permanentPassword" type="password" autocomplete="current-password"><label>Ketik HAPUS PERMANEN</label><input id="permanentPhrase" autocomplete="off"><div class="notice" id="permanentNotice"></div><div class="modal-actions"><button id="cancelPermanent" class="secondary" type="button">Batal</button><button id="confirmPermanent" class="primary" type="button">Hapus Permanen</button></div></div>
</div>
<div id="restoreBackupModal" class="modal-bg hidden">
 <div class="modal"><h2>Pulihkan Backup</h2><p class="muted">Data produk, pesanan, pengiriman, stok, dan log aktivitas akan diganti sesuai file backup. Akun admin dan sesi login tetap aman.</p><label>Password Administrator</label><input id="restorePassword" type="password" autocomplete="current-password"><label>Ketik PULIHKAN DATA</label><input id="restorePhrase" autocomplete="off"><div class="notice" id="restoreNotice"></div><div class="modal-actions"><button id="cancelRestore" class="secondary" type="button">Batal</button><button id="confirmRestore" class="primary" type="button">Pulihkan Data</button></div></div>
</div>

<div id="productModal" class="modal-bg hidden">
 <div class="modal">
  <h2 id="productModalTitle">Tambah Produk</h2>
  <form id="productForm">
   <div class="form-grid">
    <div><label>Kode</label><input id="productSku" required maxlength="60" placeholder="Contoh: CAP-BLK-001"></div>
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
<div id="setStockModal" class="modal-bg hidden">
 <div class="modal"><h2>Atur Stok Fisik</h2><form id="setStockForm">
  <label>Produk</label><select id="setStockProduct" required><option value="">Pilih produk</option></select>
  <label>Jumlah stok hasil hitung fisik</label><input id="setStockValue" type="number" min="0" step="1" required>
  <label>Catatan (opsional)</label><textarea id="setStockNotes" rows="2" maxlength="250" placeholder="Contoh: Hasil stok opname"></textarea>
  <div id="setStockNotice" class="notice"></div>
  <div class="modal-actions"><button id="cancelSetStock" class="secondary" type="button">Batal</button><button id="saveSetStock" class="primary" type="submit">Simpan Stok Fisik</button></div>
 </form></div>
</div>
<div id="orderModal" class="modal-bg hidden"><div class="modal"><h2>Catat Pesanan</h2><form id="orderForm">
 <label>Nomor Pesanan</label><input id="orderNumber" required maxlength="80" placeholder="Nomor pesanan dari platform">
 <div class="form-grid"><div><label>Platform</label><select id="orderPlatform"><option>Website</option><option>TikTok Shop</option><option>Shopee</option></select></div><div><label>Status Pembayaran</label><select id="orderPayment"><option value="unpaid">Belum dibayar</option><option value="paid">Sudah dibayar</option></select></div></div>
 <label>Nomor Resi (opsional)</label><input id="orderTrackingNumber" maxlength="100" placeholder="Isi jika resi sudah tersedia">
 <div id="orderItems"><div class="order-item"><label>Produk</label><select class="order-product" required></select><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required></div></div>
 <button id="addOrderItem" class="secondary" type="button" style="margin-top:12px">＋ Tambah Produk</button>
 <p class="muted" style="margin-top:12px">Stok belum berkurang saat pesanan dicatat. Stok berkurang ketika kamu menekan tombol Proses.</p>
 <div id="orderNotice" class="notice"></div><div class="modal-actions"><button id="cancelOrder" class="secondary" type="button">Batal</button><button id="saveOrder" class="primary" type="submit">Simpan Pesanan</button></div>
 </form></div></div>
<div id="toast" class="toast hidden" role="status"></div>

<script src="https://cdn.jsdelivr.net/npm/xlsx-js-style@1.2.0/dist/xlsx.bundle.js"></script>
<script src="https://cdn.jsdelivr.net/npm/jspdf@2.5.1/dist/jspdf.umd.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/jspdf-autotable@3.8.4/dist/jspdf.plugin.autotable.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/html2canvas@1.4.1/dist/html2canvas.min.js"></script>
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
   </div>
  </section>

  <section id="productsPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Produk</h2><p class="muted">Kelola kode, varian, harga, dan stok fisik.</p></div><button id="addProductButton" class="primary" type="button">＋ Tambah Produk</button></div>
   <div class="toolbar"><input id="productSearch" type="search" placeholder="Cari kode, nama, atau varian..."><button id="refreshProducts" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Kode</th><th>Nama Produk</th><th>Varian</th><th>Harga</th><th>Stok</th><th>Aksi</th></tr></thead><tbody id="productsBody"><tr><td colspan="6" class="empty">Memuat produk...</td></tr></tbody></table></div>
  </section>

  <section id="stockPage" class="hidden">
   <div class="section-head"><div><h2>Pergerakan Stok</h2><p class="muted">Riwayat stok masuk dan keluar.</p></div><div><button id="adjustStockButton" class="secondary" type="button">＋ Stok Masuk/Keluar</button> <button id="setStockButton" class="primary" type="button">⚙ Atur Stok Fisik</button></div></div>
   <div class="toolbar stock-toolbar">
    <button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button>
    <span id="stockSelectionCount" class="muted">0 dipilih</span>
    <button id="deleteSelectedStock" class="secondary" type="button" disabled>Hapus yang Dipilih</button>
   </div>
   <div class="table-wrap"><table><thead><tr><th><input id="selectAllStock" type="checkbox" aria-label="Pilih semua riwayat stok"></th><th>Waktu</th><th>Kode</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr></thead><tbody id="stockBody"><tr><td colspan="8" class="empty">Memuat riwayat...</td></tr></tbody></table></div>
  </section>

  <section id="ordersPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Pesanan</h2><p class="muted">Catat pesanan dari tiga platform dan proses saat siap.</p></div><button id="addOrderButton" class="primary" type="button">＋ Catat Pesanan</button></div>
   <div class="toolbar"><button id="refreshOrders" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Nomor</th><th>Tanggal</th><th>Platform</th><th>No. Resi</th><th>Total</th><th>Status</th><th>Aksi</th></tr></thead><tbody id="ordersBody"><tr><td colspan="7" class="empty">Memuat pesanan...</td></tr></tbody></table></div>
  </section>

  <section id="trashPage" class="hidden">
   <div class="section-head"><div><h2>Tempat Sampah Pesanan</h2><p class="muted">Pesanan yang dipindahkan ke sini tidak dihitung dalam rekap. Stok tidak berubah.</p></div><button id="refreshTrash" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>No. Pesanan</th><th>Tanggal</th><th>Platform</th><th>Total</th><th>Dihapus</th><th>Aksi</th></tr></thead><tbody id="trashBody"><tr><td colspan="6" class="empty">Memuat...</td></tr></tbody></table></div>
  </section>

  <section id="backupsPage" class="hidden">
   <div class="section-head"><div><h2>Backup Google Drive</h2><p class="muted">Backup otomatis setiap hari pukul 02.00 WIB dan bisa dibuat manual kapan saja.</p></div><button id="refreshBackups" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="panel" style="margin-bottom:15px"><h3>Cadangkan Data Sekarang</h3><p>Salinan data bisnis akan disimpan sebagai file baru di folder Google Drive Capstify Backup. File backup sebelumnya tidak ditimpa.</p><button id="createBackup" class="primary" type="button" style="margin-top:15px;width:100%">☁️ Backup Sekarang</button><div id="backupNotice" class="muted" style="margin-top:12px"></div></div>
   <div class="panel"><h3>Riwayat Backup & Pemulihan</h3><p style="margin-bottom:12px">Pemulihan akan mengganti data bisnis dengan isi backup yang dipilih. Akun admin dan sesi login tidak disentuh. Sistem membuat backup pengaman sebelum pemulihan.</p><div class="table-wrap"><table><thead><tr><th>Nama File</th><th>Jenis</th><th>Status</th><th>Waktu</th><th>Aksi</th></tr></thead><tbody id="backupsBody"><tr><td colspan="5" class="empty">Memuat backup...</td></tr></tbody></table></div></div>
  </section>

  <section id="reportsPage" class="hidden">
   <div class="section-head"><div><h2>Rekap Penjualan</h2><p class="muted">Unduh laporan berdasarkan periode.</p></div></div>
   <div class="panel">
    <label>Jenis Rekap</label><select id="reportPeriod"><option value="daily">Harian</option><option value="weekly">Mingguan</option><option value="monthly">Bulanan</option></select>
    <div class="form-grid"><div><label>Tanggal / Bulan Acuan</label><input id="reportDate" type="date"></div><div><label>Format Unduhan</label><select id="reportFormat"><option value="xlsx">Excel (.xlsx)</option><option value="pdf">PDF (.pdf)</option><option value="jpg">Gambar (.jpg)</option></select></div></div>
    <button id="downloadReport" class="primary" type="button" style="width:100%;margin-top:14px">⬇ Download Rekap</button>
    <p class="muted" id="reportRange" style="margin-top:12px">Pilih periode laporan.</p><div id="reportSummary" class="muted" style="margin-top:12px"></div>
   </div>
  </section>
 </main>
</div>

<div id="permanentDeleteModal" class="modal-bg hidden">
 <div class="modal"><h2>Hapus Pesanan Permanen</h2><p class="muted">Tindakan ini tidak dapat dibatalkan. Stok tidak akan diubah.</p><label>Password Administrator</label><input id="permanentPassword" type="password" autocomplete="current-password"><label>Ketik HAPUS PERMANEN</label><input id="permanentPhrase" autocomplete="off"><div class="notice" id="permanentNotice"></div><div class="modal-actions"><button id="cancelPermanent" class="secondary" type="button">Batal</button><button id="confirmPermanent" class="primary" type="button">Hapus Permanen</button></div></div>
</div>
<div id="restoreBackupModal" class="modal-bg hidden">
 <div class="modal"><h2>Pulihkan Backup</h2><p class="muted">Data produk, pesanan, pengiriman, stok, dan log aktivitas akan diganti sesuai file backup. Akun admin dan sesi login tetap aman.</p><label>Password Administrator</label><input id="restorePassword" type="password" autocomplete="current-password"><label>Ketik PULIHKAN DATA</label><input id="restorePhrase" autocomplete="off"><div class="notice" id="restoreNotice"></div><div class="modal-actions"><button id="cancelRestore" class="secondary" type="button">Batal</button><button id="confirmRestore" class="primary" type="button">Pulihkan Data</button></div></div>
</div>

<div id="productModal" class="modal-bg hidden">
 <div class="modal">
  <h2 id="productModalTitle">Tambah Produk</h2>
  <form id="productForm">
   <div class="form-grid">
    <div><label>Kode</label><input id="productSku" required maxlength="60" placeholder="Contoh: CAP-BLK-001"></div>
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
<div id="setStockModal" class="modal-bg hidden">
 <div class="modal"><h2>Atur Stok Fisik</h2><form id="setStockForm">
  <label>Produk</label><select id="setStockProduct" required><option value="">Pilih produk</option></select>
  <label>Jumlah stok hasil hitung fisik</label><input id="setStockValue" type="number" min="0" step="1" required>
  <label>Catatan (opsional)</label><textarea id="setStockNotes" rows="2" maxlength="250" placeholder="Contoh: Hasil stok opname"></textarea>
  <div id="setStockNotice" class="notice"></div>
  <div class="modal-actions"><button id="cancelSetStock" class="secondary" type="button">Batal</button><button id="saveSetStock" class="primary" type="submit">Simpan Stok Fisik</button></div>
 </form></div>
</div>
<div id="orderModal" class="modal-bg hidden"><div class="modal"><h2>Catat Pesanan</h2><form id="orderForm">
 <label>Nomor Pesanan</label><input id="orderNumber" required maxlength="80" placeholder="Nomor pesanan dari platform">
 <div class="form-grid"><div><label>Platform</label><select id="orderPlatform"><option>Website</option><option>TikTok Shop</option><option>Shopee</option></select></div><div><label>Status Pembayaran</label><select id="orderPayment"><option value="unpaid">Belum dibayar</option><option value="paid">Sudah dibayar</option></select></div></div>
 <label>Nomor Resi (opsional)</label><input id="orderTrackingNumber" maxlength="100" placeholder="Isi jika resi sudah tersedia">
 <div id="orderItems"><div class="order-item"><label>Produk</label><select class="order-product" required></select><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required></div></div>
 <button id="addOrderItem" class="secondary" type="button" style="margin-top:12px">＋ Tambah Produk</button>
 <p class="muted" style="margin-top:12px">Stok belum berkurang saat pesanan dicatat. Stok berkurang ketika kamu menekan tombol Proses.</p>
 <div id="orderNotice" class="notice"></div><div class="modal-actions"><button id="cancelOrder" class="secondary" type="button">Batal</button><button id="saveOrder" class="primary" type="submit">Simpan Pesanan</button></div>
 </form></div></div>
<div id="toast" class="toast hidden" role="status"></div>

<script src="https://cdn.jsdelivr.net/npm/xlsx-js-style@1.2.0/dist/xlsx.bundle.js"></script>
<script src="https://cdn.jsdelivr.net/npm/jspdf@2.5.1/dist/jspdf.umd.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/jspdf-autotable@3.8.4/dist/jspdf.plugin.autotable.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/html2canvas@1.4.1/dist/html2canvas.min.js"></script>
<script>
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let products = [];
  let selectedStockIds = new Set();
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
    const pages = ["dashboard", "products", "stock", "orders", "trash", "reports", "backups"];
    if (!pages.includes(page)) return;
    pages.forEach(name => $(name + "Page").classList.toggle("hidden", name !== page));
    document.querySelectorAll(".nav").forEach(button => {
      button.classList.toggle("active", button.dataset.page === page);
    });
    const titles = {
      dashboard: ["Dashboard", "Ringkasan aktivitas operasional"],
      products: ["Produk & Kode", "Kelola katalog dan stok fisik"],
      stock: ["Pergerakan Stok", "Riwayat stok masuk dan keluar"],
      orders: ["Pesanan", "Catat dan proses pesanan dari semua platform"],
      trash: ["Tempat Sampah Pesanan", "Pulihkan atau hapus permanen pesanan"],
      reports: ["Rekap Penjualan", "Unduh laporan harian, mingguan, atau bulanan"],
      backups: ["Backup Google Drive", "Cadangkan dan pulihkan data bisnis"]
    };
    $("pageTitle").textContent = titles[page][0];
    $("pageSubtitle").textContent = titles[page][1];
    if (page === "dashboard") loadDashboard();
    if (page === "products") loadProducts();
    if (page === "stock") loadStockMovements();
    if (page === "orders") loadOrders();
    if (page === "trash") loadTrash();
    if (page === "backups") loadBackups();
    if (page === "reports") updateReportRange();
  }

  document.querySelectorAll(".nav").forEach(button => {
    button.addEventListener("click", () => { setPage(button.dataset.page); closeMenuPopup(); });
  });
  function closeMenuPopup(){const popup=$("menuPopup"),trigger=$("menuTrigger");if(popup)popup.classList.add("hidden");if(trigger)trigger.setAttribute("aria-expanded","false");}
  $("menuTrigger").addEventListener("click",()=>{const popup=$("menuPopup"),open=popup.classList.toggle("hidden")===false;$("menuTrigger").setAttribute("aria-expanded",String(open));});
  document.addEventListener("click",e=>{if(!e.target.closest("#menuPopup")&&!e.target.closest("#menuTrigger"))closeMenuPopup();});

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
    if (!confirm("Hapus produk " + product.sku + "?\nTindakan ini tidak dapat dibatalkan.")) return;
    try {
      const result = await apiFetch("/api/products/" + id, { method: "DELETE" });
      showToast(result.message || "Produk dihapus.");
      await loadProducts();
      await loadDashboard();
    } catch (error) {
      showToast(error.message);
    }
  }

  function syncStockSelection() {
    const rows = [...$("stockBody").querySelectorAll("[data-stock-id]")];
    const chosen = rows.filter(row => selectedStockIds.has(Number(row.dataset.stockId)));
    $("stockSelectionCount").textContent = selectedStockIds.size + " dipilih";
    $("deleteSelectedStock").disabled = selectedStockIds.size === 0;
    $("selectAllStock").checked = rows.length > 0 && chosen.length === rows.length;
    $("selectAllStock").indeterminate = chosen.length > 0 && chosen.length < rows.length;
    rows.forEach(row => {
      const checkbox = row.querySelector(".stock-check");
      if (checkbox) checkbox.checked = selectedStockIds.has(Number(row.dataset.stockId));
    });
  }

  async function loadStockMovements() {
    $("stockBody").innerHTML = '<tr><td colspan="8" class="empty">Memuat riwayat...</td></tr>';
    $("selectAllStock").checked = false;
    $("selectAllStock").indeterminate = false;
    try {
      const data = await apiFetch("/api/stock-movements");
      const rows = data.movements || [];
      const visible = new Set(rows.map(row => Number(row.id)));
      selectedStockIds = new Set([...selectedStockIds].filter(id => visible.has(id)));
      if (!rows.length) {
        $("stockBody").innerHTML = '<tr><td colspan="8" class="empty">Belum ada pergerakan stok.</td></tr>';
        syncStockSelection();
        return;
      }
      $("stockBody").innerHTML = rows.map(row => {
        const incoming = row.movement_type === "in";
        const date = row.created_at ? new Date(row.created_at).toLocaleString("id-ID") : "-";
        return \`<tr data-stock-id="\${Number(row.id)}">
          <td><input class="stock-check" type="checkbox" data-stock-check="\${Number(row.id)}" aria-label="Pilih riwayat stok"></td>
          <td>\${escapeHtml(date)}</td>
          <td><strong>\${escapeHtml(row.sku || "-")}</strong></td>
          <td>\${escapeHtml(row.name || "-")} \${escapeHtml(row.variant || "")}</td>
          <td>\${incoming ? "Masuk" : "Keluar"}</td>
          <td>\${incoming ? "+" : "-"}\${number(row.quantity)}</td>
          <td>\${escapeHtml(row.reference || "-")}</td>
          <td>\${escapeHtml(row.notes || "-")}</td>
        </tr>\`;
      }).join("");
      $("stockBody").querySelectorAll("[data-stock-check]").forEach(checkbox => {
        checkbox.addEventListener("change", () => {
          const id = Number(checkbox.dataset.stockCheck);
          if (checkbox.checked) selectedStockIds.add(id);
          else selectedStockIds.delete(id);
          syncStockSelection();
        });
      });
      syncStockSelection();
    } catch (error) {
      $("stockBody").innerHTML = '<tr><td colspan="8" class="empty">' + escapeHtml(error.message) + '</td></tr>';
      syncStockSelection();
    }
  }

  $("selectAllStock").addEventListener("change", () => {
    $("stockBody").querySelectorAll("[data-stock-id]").forEach(row => {
      const id = Number(row.dataset.stockId);
      if ($("selectAllStock").checked) selectedStockIds.add(id);
      else selectedStockIds.delete(id);
    });
    syncStockSelection();
  });

  $("deleteSelectedStock").addEventListener("click", async () => {
    const ids = [...selectedStockIds];
    if (!ids.length) return;
    if (!confirm("Hapus " + ids.length + " riwayat stok yang dipilih? Stok produk tidak akan berubah.")) return;
    const button = $("deleteSelectedStock");
    button.disabled = true;
    try {
      const result = await apiFetch("/api/stock-movements", {
        method: "DELETE",
        body: { ids }
      });
      selectedStockIds.clear();
      showToast(result.message || "Riwayat stok berhasil dihapus.");
      await loadStockMovements();
    } catch (error) {
      showToast(error.message);
      syncStockSelection();
    }
  });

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

  async function populateProductSelect(select) {
    const data = await apiFetch("/api/products"); products = data.products || [];
    select.innerHTML = '<option value="">Pilih produk</option>' + products.map(p => \`<option value="\${Number(p.id)}">\${escapeHtml(p.sku)} — \${escapeHtml(p.name)} (stok \${number(p.stock)})</option>\`).join("");
  }

  $("setStockButton").addEventListener("click", async () => {
    try { await populateProductSelect($("setStockProduct")); $("setStockForm").reset(); $("setStockNotice").textContent=""; $("setStockModal").classList.remove("hidden"); }
    catch(e){ showToast(e.message); }
  });
  function closeSetStock(){ $("setStockModal").classList.add("hidden"); }
  $("cancelSetStock").addEventListener("click", closeSetStock);
  $("setStockModal").addEventListener("click",e=>{if(e.target===$("setStockModal"))closeSetStock();});
  $("setStockForm").addEventListener("submit",async e=>{
    e.preventDefault(); const btn=$("saveSetStock"); btn.disabled=true; $("setStockNotice").textContent="";
    try { const r=await apiFetch("/api/stock-set",{method:"POST",body:{productId:Number($("setStockProduct").value),stock:Number($("setStockValue").value),notes:$("setStockNotes").value}}); closeSetStock(); showToast(r.message); await loadProducts(); await loadStockMovements(); await loadDashboard(); }
    catch(err){ $("setStockNotice").textContent=err.message; } finally{btn.disabled=false;}
  });
    async function loadOrders(){
    $("ordersBody").innerHTML='<tr><td colspan="7" class="empty">Memuat pesanan...</td></tr>';
    try{const d=await apiFetch("/api/orders"); const rows=d.orders||[];
      if(!rows.length){$("ordersBody").innerHTML='<tr><td colspan="7" class="empty">Belum ada pesanan. Tekan Catat Pesanan untuk mulai.</td></tr>';return;}
      $("ordersBody").innerHTML=rows.map(o=>{const status=String(o.order_status||"new").toLowerCase(); const label={new:"Baru",processing:"Diproses",shipped:"Dikirim",delivered:"Selesai",cancelled:"Dibatalkan"}[status]||status; const date=o.created_at?new Date(o.created_at).toLocaleString("id-ID"):"-"; const actions=status==="new"?\`<button class="action" data-process="\${Number(o.id)}">Proses</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:status==="processing"?\`<button class="action" data-ship="\${Number(o.id)}">Tandai Dikirim</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:status==="shipped"?\`<button class="action" data-done="\${Number(o.id)}">Selesai</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:""; return \`<tr><td><strong>\${escapeHtml(o.order_number)}</strong></td><td>\${escapeHtml(date)}</td><td>\${escapeHtml(o.platform)}</td><td>\${escapeHtml(o.tracking_number||"—")}</td><td>\${money(o.total_amount)}</td><td>\${label}</td><td>\${actions}<button class="action delete" data-trash="\${Number(o.id)}">Hapus</button></td></tr>\`;}).join("");
      $("ordersBody").querySelectorAll("[data-process]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.process),"processing","Proses pesanan ini? Stok akan otomatis berkurang.")));
      $("ordersBody").querySelectorAll("[data-ship]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.ship),"shipped","Tandai pesanan sudah dikirim?")));
      $("ordersBody").querySelectorAll("[data-done]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.done),"delivered","Tandai pesanan selesai?")));
      $("ordersBody").querySelectorAll("[data-cancel]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.cancel),"cancelled","Batalkan pesanan? Jika sudah diproses, stok akan dikembalikan.")));
      $("ordersBody").querySelectorAll("[data-trash]").forEach(b=>b.addEventListener("click",()=>moveOrderToTrash(Number(b.dataset.trash))));
    }catch(e){$("ordersBody").innerHTML=\`<tr><td colspan="7" class="empty">\${escapeHtml(e.message)}</td></tr>\`;}
  }
  async function changeOrderStatus(id,status,question){if(!confirm(question))return;try{const r=await apiFetch(\`/api/orders/\${id}/status\`,{method:"POST",body:{status}});showToast(r.message);await loadOrders();await loadDashboard();await loadProducts();await loadStockMovements();}catch(e){showToast(e.message);}}
  async function moveOrderToTrash(id){if(!confirm("Pindahkan pesanan ini ke Tempat Sampah? Stok tidak akan berubah."))return;try{const r=await apiFetch("/api/orders/"+id+"/trash",{method:"POST",body:{}});showToast(r.message);await loadOrders();await loadDashboard();}catch(e){showToast(e.message);}}
  async function loadTrash(){const body=$("trashBody");body.innerHTML='<tr><td colspan="6" class="empty">Memuat...</td></tr>';try{const d=await apiFetch("/api/orders/trash");const rows=d.orders||[];if(!rows.length){body.innerHTML='<tr><td colspan="6" class="empty">Tempat Sampah kosong.</td></tr>';return;}body.innerHTML=rows.map(o=>'<tr><td><strong>'+escapeHtml(o.order_number)+'</strong></td><td>'+escapeHtml(o.created_at?new Date(o.created_at).toLocaleString("id-ID"):"-")+'</td><td>'+escapeHtml(o.platform||"-")+'</td><td>'+money(o.total_amount)+'</td><td>'+escapeHtml(o.deleted_at?new Date(o.deleted_at).toLocaleString("id-ID"):"-")+'</td><td><button class="action" data-restore-order="'+Number(o.id)+'">Pulihkan</button><button class="action delete" data-permanent-order="'+Number(o.id)+'">Hapus Permanen</button></td></tr>').join("");body.querySelectorAll("[data-restore-order]").forEach(b=>b.addEventListener("click",async()=>{if(!confirm("Pulihkan pesanan ini?"))return;try{const r=await apiFetch("/api/orders/"+Number(b.dataset.restoreOrder)+"/restore",{method:"POST",body:{}});showToast(r.message);loadTrash();loadDashboard();}catch(e){showToast(e.message);}}));body.querySelectorAll("[data-permanent-order]").forEach(b=>b.addEventListener("click",()=>openPermanentDelete(Number(b.dataset.permanentOrder))));}catch(e){body.innerHTML='<tr><td colspan="6" class="empty">'+escapeHtml(e.message)+'</td></tr>';}}
  let permanentOrderId=null;
  function openPermanentDelete(id){permanentOrderId=id;$("permanentPassword").value="";$("permanentPhrase").value="";$("permanentNotice").textContent="";$("permanentDeleteModal").classList.remove("hidden");}
  function closePermanentDelete(){$("permanentDeleteModal").classList.add("hidden");permanentOrderId=null;}
  $("cancelPermanent").addEventListener("click",closePermanentDelete);
  $("confirmPermanent").addEventListener("click",async()=>{if(!permanentOrderId)return;const btn=$("confirmPermanent");btn.disabled=true;try{const r=await apiFetch("/api/orders/"+permanentOrderId+"/permanent",{method:"DELETE",body:{password:$("permanentPassword").value,confirmation:$("permanentPhrase").value}});closePermanentDelete();showToast(r.message);loadTrash();}catch(e){$("permanentNotice").textContent=e.message;}finally{btn.disabled=false;}});
  $("refreshTrash").addEventListener("click",loadTrash);

  async function loadBackups(){const body=$("backupsBody");body.innerHTML='<tr><td colspan="5" class="empty">Memuat...</td></tr>';try{const d=await apiFetch("/api/backups");const rows=d.jobs||[];if(!rows.length){body.innerHTML='<tr><td colspan="5" class="empty">Belum ada backup. Buat backup pertama dengan tombol di atas.</td></tr>';return;}body.innerHTML=rows.map(x=>'<tr><td>'+escapeHtml(x.file_name||x.file_id||"Permintaan backup")+'</td><td>'+(x.action==="restore"?"Pemulihan":"Backup")+'</td><td>'+escapeHtml(({pending:"Menunggu Apps Script",processing:"Sedang diproses",completed:"Selesai",failed:"Gagal"})[x.status]||x.status)+'</td><td>'+escapeHtml(x.created_at?new Date(x.created_at.replace(" ","T")+"Z").toLocaleString("id-ID"):"-")+'</td><td>'+(x.action==="backup"&&x.status==="completed"?'<button class="action" data-restore-backup="'+escapeHtml(x.file_id||"")+'">Pulihkan</button>':"-")+'</td></tr>').join("");body.querySelectorAll("[data-restore-backup]").forEach(b=>b.addEventListener("click",()=>openRestoreBackup(b.dataset.restoreBackup)));}catch(e){body.innerHTML='<tr><td colspan="5" class="empty">'+escapeHtml(e.message)+'</td></tr>';}}
  $("refreshBackups").addEventListener("click",loadBackups);
  $("createBackup").addEventListener("click",async()=>{const btn=$("createBackup");btn.disabled=true;$("backupNotice").textContent="Mengirim permintaan backup...";try{const r=await apiFetch("/api/backups/request",{method:"POST",body:{}});$("backupNotice").textContent=r.message+" Periksa kembali beberapa saat lagi.";showToast("Permintaan backup dikirim.");loadBackups();}catch(e){$("backupNotice").textContent=e.message;}finally{btn.disabled=false;}});
  let restoreFileId=null;
  function openRestoreBackup(fileId){restoreFileId=fileId;$("restorePassword").value="";$("restorePhrase").value="";$("restoreNotice").textContent="";$("restoreBackupModal").classList.remove("hidden");}
  function closeRestoreBackup(){$("restoreBackupModal").classList.add("hidden");restoreFileId=null;}
  $("cancelRestore").addEventListener("click",closeRestoreBackup);
  $("confirmRestore").addEventListener("click",async()=>{if(!restoreFileId)return;if(!confirm("PERINGATAN: Data bisnis saat ini akan diganti. Lanjutkan hanya jika kamu yakin."))return;const btn=$("confirmRestore");btn.disabled=true;try{const r=await apiFetch("/api/backups/restore",{method:"POST",body:{fileId:restoreFileId,password:$("restorePassword").value,confirmation:$("restorePhrase").value}});closeRestoreBackup();$("backupNotice").textContent=r.message;showToast("Permintaan pemulihan dikirim.");loadBackups();}catch(e){$("restoreNotice").textContent=e.message;}finally{btn.disabled=false;}});

  $("refreshOrders").addEventListener("click",loadOrders);
  $("addOrderButton").addEventListener("click",async()=>{try{const wrap=$("orderItems");wrap.innerHTML='<div class="order-item"><label>Produk</label><select class="order-product" required></select><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required></div>';await populateProductSelect(wrap.querySelector("select"));$("orderForm").reset();await populateProductSelect(wrap.querySelector("select"));$("orderNotice").textContent="";$("orderModal").classList.remove("hidden");}catch(e){showToast(e.message);}});
  $("addOrderItem").addEventListener("click",async()=>{const div=document.createElement("div");div.className="order-item";div.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center"><label>Produk tambahan</label><button type="button" class="action delete remove-item">Hapus</button></div><select class="order-product" required></select><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required>';$("orderItems").appendChild(div);div.querySelector(".remove-item").addEventListener("click",()=>div.remove());try{await populateProductSelect(div.querySelector("select"));}catch(e){showToast(e.message);}});
  function closeOrder(){$("orderModal").classList.add("hidden");}
  $("cancelOrder").addEventListener("click",closeOrder); $("orderModal").addEventListener("click",e=>{if(e.target===$("orderModal"))closeOrder();});
  $("orderForm").addEventListener("submit",async e=>{e.preventDefault();const btn=$("saveOrder");btn.disabled=true;$("orderNotice").textContent="";const items=[...document.querySelectorAll("#orderItems .order-item")].map(x=>({productId:Number(x.querySelector(".order-product").value),quantity:Number(x.querySelector(".order-quantity").value)}));try{const r=await apiFetch("/api/orders",{method:"POST",body:{orderNumber:$("orderNumber").value,platform:$("orderPlatform").value,paymentStatus:$("orderPayment").value,trackingNumber:$("orderTrackingNumber").value,items}});closeOrder();showToast(r.message);await loadOrders();await loadDashboard();}catch(err){$("orderNotice").textContent=err.message;}finally{btn.disabled=false;}});

  function dateOnly(d){return \`\${d.getFullYear()}-\${String(d.getMonth()+1).padStart(2,"0")}-\${String(d.getDate()).padStart(2,"0")}\`;}
  function reportDates(){const raw=$("reportDate").value||dateOnly(new Date());const d=new Date(raw+"T12:00:00");let from,to;const period=$("reportPeriod").value;if(period==="monthly"){from=new Date(d.getFullYear(),d.getMonth(),1);to=new Date(d.getFullYear(),d.getMonth()+1,0);}else if(period==="weekly"){const day=(d.getDay()+6)%7;from=new Date(d);from.setDate(d.getDate()-day);to=new Date(from);to.setDate(from.getDate()+6);}else{from=new Date(d);to=new Date(d);}return {from:dateOnly(from),to:dateOnly(to)};}
  function updateReportRange(){if(!$('reportDate').value)$('reportDate').value=dateOnly(new Date());const r=reportDates();$('reportRange').textContent=\`Periode: \${r.from} sampai \${r.to}\`;}
  $("reportPeriod").addEventListener("change",updateReportRange);$("reportDate").addEventListener("change",updateReportRange);
  function downloadBlob(blob, filename){const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=filename;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1500);}
  function reportPeriodLabel(){const p=$("reportPeriod").value;return p==="weekly"?"MINGGUAN":p==="monthly"?"BULANAN":"HARIAN";}
  function reportTitle(){return "REKAP PENJUALAN "+reportPeriodLabel();}
  function reportTableRows(rows){return rows.map((x,i)=>[i+1,x.created_at?new Date(x.created_at).toLocaleDateString("id-ID"):"-",x.order_number||"—",x.platform||"-",x.sku||"-",x.product_name||"-",x.variant||"-",Number(x.quantity||0),Number(x.unit_price||0),Number(x.subtotal||0)]);}

  function buildReportVisual(range,data){
    const wrap=document.createElement("div");
    wrap.style.cssText="position:fixed;left:-20000px;top:0;width:1400px;padding:32px;background:#fff;color:#1f2937;font-family:Arial,sans-serif;box-sizing:border-box";
    const rows=reportTableRows(data.rows||[]);
    const headers=["No.","Tanggal","No. Pesanan","Platform","Kode","Produk","Varian","Qty","Harga Satuan","Subtotal"];
    const esc=v=>escapeHtml(String(v??"—"));
    wrap.innerHTML=\`<div style="padding:24px;background:#fff;border:1px solid #e5e7eb">
      <div style="font-size:12px;font-weight:700;letter-spacing:2px;color:#64748b">CAPSTIFY</div>
      <h1 style="font-size:25px;margin:8px 0;color:#111827">\${reportTitle()}</h1>
      <div style="font-size:13px;color:#64748b">Periode: \${esc(range.from)} sampai \${esc(range.to)}</div>
      <div style="display:flex;gap:32px;margin:20px 0;padding:14px 0;border-top:1px solid #e5e7eb;border-bottom:1px solid #e5e7eb">
       <div><div style="font-size:11px;color:#64748b">JUMLAH PESANAN</div><strong style="font-size:22px">\${number(data.summary.orderCount)}</strong></div>
       <div><div style="font-size:11px;color:#64748b">TOTAL OMZET</div><strong style="font-size:22px">\${money(data.summary.revenue)}</strong></div>
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:11px">
       <thead><tr>\${headers.map(h=>\`<th style="padding:9px 7px;text-align:left;background:#f3f4f6;border-bottom:1px solid #d1d5db;color:#374151">\${h}</th>\`).join("")}</tr></thead>
       <tbody>\${rows.map(r=>\`<tr>\${r.map((v,j)=>\`<td style="padding:8px 7px;border-bottom:1px solid #e5e7eb;color:#374151;\${[0,7,8,9].includes(j)?"text-align:right;":""}">\${esc([0,7].includes(j)?number(v):[8,9].includes(j)?money(v):v)}</td>\`).join("")}</tr>\`).join("")}</tbody>
      </table>
      <div style="font-size:10px;color:#9ca3af;margin-top:18px">Rekap Penjualan Capstify</div>
     </div>\`;
    document.body.appendChild(wrap);return wrap;
  }

  $("downloadReport").addEventListener("click",async()=>{
    const range=reportDates(),format=$("reportFormat").value,btn=$("downloadReport");btn.disabled=true;$("reportSummary").textContent="Menyiapkan rekap...";
    try{
      const d=await apiFetch(\`/api/reports?from=\${range.from}&to=\${range.to}\`);
      $("reportSummary").textContent=\`Jumlah pesanan: \${number(d.summary.orderCount)} · Omzet (tidak termasuk pesanan batal): \${money(d.summary.revenue)}\`;
      const filename=\`Rekap-Penjualan-Capstify-\${reportPeriodLabel()}-\${range.from}-\${range.to}\`;
      const headers=["No.","Tanggal","No. Pesanan","Platform","Kode","Produk","Varian","Qty","Harga Satuan","Subtotal"];
      const table=reportTableRows(d.rows||[]);

      if(format==="xlsx"){
        if(!window.XLSX)throw new Error("Library Excel tidak termuat. Periksa koneksi internet lalu coba lagi.");
        const aoa=[["REKAP PENJUALAN CAPSTIFY"],[reportTitle()],[\`Periode: \${range.from} s.d. \${range.to}\`],[\`Jumlah Pesanan: \${number(d.summary.orderCount)}\`,"","","","Omzet:",money(d.summary.revenue)],[],headers,...table];
        const ws=XLSX.utils.aoa_to_sheet(aoa);
        ws["!cols"]=[{wch:7},{wch:14},{wch:22},{wch:16},{wch:16},{wch:30},{wch:18},{wch:8},{wch:19},{wch:19}];
        ws["!merges"]=[{s:{r:0,c:0},e:{r:0,c:9}},{s:{r:1,c:0},e:{r:1,c:9}},{s:{r:2,c:0},e:{r:2,c:9}}];
        ws["!freeze"]={xSplit:0,ySplit:6};ws["!autofilter"]={ref:\`A6:J\${6+table.length}\`};
        const setStyle=(addr,style)=>{if(ws[addr])ws[addr].s=style;};
        const titleStyle={font:{name:"Aptos",sz:18,bold:true,color:{rgb:"17365D"}},alignment:{vertical:"center"}};
        const subStyle={font:{name:"Aptos",sz:12,bold:true,color:{rgb:"334155"}}};
        for(let c=0;c<10;c++){const col=XLSX.utils.encode_col(c);setStyle(\`\${col}1\`,titleStyle);setStyle(\`\${col}2\`,subStyle);setStyle(\`\${col}3\`,{font:{color:{rgb:"64748B"},italic:true}});setStyle(\`\${col}6\`,{font:{name:"Aptos",bold:true,color:{rgb:"FFFFFF"}},fill:{fgColor:{rgb:"274C77"}},alignment:{horizontal:"center",vertical:"center",wrapText:true},border:{bottom:{style:"medium",color:{rgb:"17365D"}}}});}
        for(let r=6;r<6+table.length;r++){for(let c=0;c<10;c++){const cell=ws[XLSX.utils.encode_cell({r,c})];if(cell){cell.s={font:{name:"Aptos",sz:10,color:{rgb:"334155"}},fill:{fgColor:{rgb:r%2===0?"F1F5F9":"FFFFFF"}},alignment:{vertical:"center",horizontal:[0,7,8,9].includes(c)?"right":"left"},border:{bottom:{style:"thin",color:{rgb:"E2E8F0"}}}};}}}
        ws["!rows"]=[{hpt:30},{hpt:22},{hpt:20},{hpt:20},{hpt:8},{hpt:26}];

        const wb=XLSX.utils.book_new();
        XLSX.utils.book_append_sheet(wb,ws,"Data Penjualan");

        const makeSummary=(keyFn,label,sortFn)=>{
          const groups=new Map();
          (d.rows||[]).forEach(row=>{
            const key=keyFn(row)||"Tidak diketahui";
            if(!groups.has(key))groups.set(key,{label:key,orders:new Set(),quantity:0,revenue:0,lines:0});
            const item=groups.get(key);
            item.orders.add(String(row.order_number||""));
            item.quantity+=Number(row.quantity||0);
            item.revenue+=Number(row.subtotal||0);
            item.lines++;
          });
          const items=[...groups.values()];
          if(sortFn)items.sort(sortFn);
          return [[label,"Jumlah Pesanan","Total Qty","Total Omzet","Baris Produk"],...items.map(x=>[x.label,x.orders.size,x.quantity,x.revenue,x.lines])];
        };
        const addSummary=(name,rows)=>{
          const sheet=XLSX.utils.aoa_to_sheet(rows);
          sheet["!cols"]=[{wch:30},{wch:18},{wch:15},{wch:22},{wch:18}];
          sheet["!freeze"]={xSplit:0,ySplit:1};
          sheet["!autofilter"]={ref:\`A1:E\${Math.max(1,rows.length)}\`};
          for(let c=0;c<5;c++){const cell=sheet[XLSX.utils.encode_cell({r:0,c})];if(cell)cell.s={font:{bold:true,color:{rgb:"FFFFFF"}},fill:{fgColor:{rgb:"274C77"}},alignment:{horizontal:"center"}};}
          for(let r=1;r<rows.length;r++)for(let c=0;c<5;c++){const cell=sheet[XLSX.utils.encode_cell({r,c})];if(cell)cell.s={font:{color:{rgb:"334155"}},fill:{fgColor:{rgb:r%2?"F1F5F9":"FFFFFF"}},border:{bottom:{style:"thin",color:{rgb:"E2E8F0"}}}};}
          XLSX.utils.book_append_sheet(wb,sheet,name);
        };
        addSummary("Ringkasan Produk",makeSummary(r=>r.product_name||"Tidak diketahui","Produk",(a,b)=>b.revenue-a.revenue));
        addSummary("Ringkasan Platform",makeSummary(r=>r.platform||"Tidak diketahui","Platform",(a,b)=>b.revenue-a.revenue));
        addSummary("Ringkasan Bulanan",makeSummary(r=>{const date=r.created_at?new Date(r.created_at):null;return date&&!isNaN(date)?date.getFullYear()+"-"+String(date.getMonth()+1).padStart(2,"0"):"Tidak diketahui";},"Bulan",(a,b)=>a.label.localeCompare(b.label)));
        XLSX.writeFile(wb,filename+".xlsx");
        showToast("Excel berhasil diunduh dengan data dan ringkasan.");
      }else if(format==="pdf"){
        if(!window.jspdf?.jsPDF)throw new Error("Library PDF tidak termuat. Periksa koneksi internet lalu coba lagi.");
        const {jsPDF}=window.jspdf;const doc=new jsPDF({orientation:"landscape",unit:"mm",format:"a4"});
        doc.setFillColor(255,255,255);doc.rect(0,0,297,210,"F");
        doc.setTextColor(100,116,139);doc.setFont("helvetica","bold");doc.setFontSize(9);doc.text("CAPSTIFY",14,14);
        doc.setTextColor(15,23,42);doc.setFontSize(18);doc.text(reportTitle(),14,24);
        doc.setFont("helvetica","normal");doc.setFontSize(9);doc.setTextColor(55,65,81);doc.text(\`Periode: \${range.from} sampai \${range.to}\`,14,31);
        doc.autoTable({
          startY:40,
          head:[headers],
          body:table.map(r=>r.map((v,i)=>[0,7].includes(i)?String(number(v)):[8,9].includes(i)?money(v):String(v??"—"))),
          styles:{font:"helvetica",fontSize:6.2,cellPadding:1.8,textColor:[55,65,81],lineColor:[229,231,235],lineWidth:.12,overflow:"linebreak"},
          headStyles:{fillColor:[243,244,246],textColor:[55,65,81],fontStyle:"bold",halign:"center"},
          alternateRowStyles:{fillColor:[249,250,251]},
          columnStyles:{
            0:{cellWidth:10,halign:"right"},
            1:{cellWidth:22},
            2:{cellWidth:34},
            3:{cellWidth:23},
            4:{cellWidth:22},
            5:{cellWidth:42},
            6:{cellWidth:27},
            7:{cellWidth:12,halign:"right"},
            8:{cellWidth:30,halign:"right"},
            9:{cellWidth:30,halign:"right"}
          },
          margin:{left:10,right:10,bottom:14},
          didDrawPage:()=>{
            doc.setFontSize(7);
            doc.setTextColor(107,114,128);
            doc.text(\`Rekap Penjualan Capstify · Halaman \${doc.internal.getNumberOfPages()}\`,12,205);
          }
        });
        doc.save(filename+".pdf");
        showToast("Rekap PDF berhasil diunduh.");
      }else if(format==="jpg"){
        if(!window.html2canvas)throw new Error("Library gambar tidak termuat. Periksa koneksi internet lalu coba lagi.");
        const visual=buildReportVisual(range,d);
        try{
          const canvas=await html2canvas(visual,{backgroundColor:"#ffffff",scale:2,useCORS:true});
          canvas.toBlob(blob=>{
            if(blob){
              downloadBlob(blob,filename+".jpg");
              showToast("Rekap JPG berhasil diunduh.");
            }else{
              showToast("Gagal membuat gambar JPG.");
            }
          },"image/jpeg",0.95);
        }finally{
          visual.remove();
        }
      }
    }catch(e){
      $("reportSummary").textContent=e.message;
      showToast(e.message);
    }finally{
      btn.disabled=false;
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
