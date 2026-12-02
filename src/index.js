const ITERATIONS = 100000;
const enc = new TextEncoder();
const SESSION_DAYS = 7;
let addonSchemaPromise = null;
let sessionSchemaPromise = null;
const BACKUP_TABLES = {
  products: ["id", "sku", "name", "variant", "price", "stock", "created_at"],
  orders: ["id", "order_number", "platform", "customer_name", "customer_phone", "shipping_address", "total_amount", "payment_status", "payment_method", "stock_deducted", "order_status", "order_date", "created_at", "updated_at", "deleted_at", "deleted_by", "refund_amount", "refund_status", "stock_returned", "refund_processed_at", "cancelled_at"],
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

let orderDateSchemaPromise = null;

async function ensureOrderDateSchema(env) {
  if (!orderDateSchemaPromise) {
    orderDateSchemaPromise = (async () => {
      const columns = await env.DB.prepare("PRAGMA table_info(orders)").all();
      const hasOrderDate = (columns.results || []).some(column => column.name === "order_date");
      if (!hasOrderDate) await env.DB.prepare("ALTER TABLE orders ADD COLUMN order_date TEXT").run();
      const shipmentColumns = await env.DB.prepare("PRAGMA table_info(shipments)").all();
      const names = new Set((shipmentColumns.results || []).map(column => column.name));
      if (!names.has("tracking_received_at")) await env.DB.prepare("ALTER TABLE shipments ADD COLUMN tracking_received_at TEXT").run();
      await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_shipments_tracking_received_at ON shipments(tracking_received_at)").run();
    })().catch(err => {
      orderDateSchemaPromise = null;
      throw err;
    });
  }
  return orderDateSchemaPromise;
}

function normalizeOrderDate(value) {
  const raw = String(value || "").trim();
  const match = /^(\d{2})-(\d{2})-(\d{4})$/.exec(raw);
  if (!match) return null;
  const day = Number(match[1]), month = Number(match[2]), year = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  return `${match[3]}-${match[2]}-${match[1]}`;
}

function normalizeIsoDate(value) {
  const raw = String(value || "").trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(raw);
  if (!match) return null;
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day ? raw : null;
}
function jakartaMidnight(value) { return value ? `${value}T00:00:00+07:00` : null; }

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
  return `capstify_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}

function clearCookie() {
  return "capstify_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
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
       WHERE deleted_at IS NULL AND date(created_at, '+7 hours') = date('now', '+7 hours')) AS orders_today,
      (SELECT COUNT(*) FROM products) AS total_products,
      (SELECT COALESCE(SUM(stock),0) FROM products) AS total_stock,
      (SELECT COUNT(*) FROM orders
       WHERE deleted_at IS NULL AND LOWER(COALESCE(order_status,'new'))
       NOT IN ('shipped','delivered','completed','partially_refunded','refunded','cancelled')) AS pending,
      (
        SELECT COALESCE(SUM(total_amount),0) FROM orders
        WHERE deleted_at IS NULL AND COALESCE(order_date, date(created_at, '+7 hours')) = date('now', '+7 hours')
      )
      - (
        SELECT COALESCE(SUM(refund_amount),0) FROM orders
        WHERE deleted_at IS NULL AND refund_processed_at IS NOT NULL
          AND date(refund_processed_at, '+7 hours') = date('now', '+7 hours')
      )
      - (
        SELECT COALESCE(SUM(total_amount),0) FROM orders
        WHERE deleted_at IS NULL AND cancelled_at IS NOT NULL
          AND date(cancelled_at, '+7 hours') = date('now', '+7 hours')
          AND COALESCE(refund_amount,0) = 0
      ) AS revenue
  `).first();
}

function validProduct(body) {
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const stock = Number(body.stock ?? 0);
  if (!name || name.length > 150) return { error: "Nama produk wajib diisi (maksimal 150 karakter)." };
  if (!Number.isSafeInteger(stock) || stock < 0 || stock > 1000000000) {
    return { error: "Stok harus berupa bilangan bulat minimal 0." };
  }
  return { name, stock };
}

async function readBody(request) {
  try { return await request.json(); }
  catch { return null; }
}

async function buildReportChatMetrics(env, from, to) {
  const result = await env.DB.prepare(`
    SELECT
      (SELECT COUNT(*) FROM orders WHERE deleted_at IS NULL
        AND COALESCE(order_date, date(created_at, '+7 hours')) BETWEEN ? AND ?) AS created_orders,
      (SELECT COUNT(DISTINCT o.id) FROM orders o INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL AND sh.tracking_received_at IS NOT NULL
        AND date(sh.tracking_received_at, '+7 hours') BETWEEN ? AND ?) AS receipt_orders,
      (SELECT COUNT(DISTINCT o.id) FROM orders o INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL AND sh.shipped_at IS NOT NULL
        AND date(sh.shipped_at, '+7 hours') BETWEEN ? AND ?) AS shipped_orders,
      (SELECT COUNT(*) FROM orders WHERE deleted_at IS NULL
        AND LOWER(COALESCE(order_status, 'new')) = 'new'
        AND COALESCE(order_date, date(created_at, '+7 hours')) BETWEEN ? AND ?) AS unprocessed_orders
  `).bind(from, to, from, to, from, to, from, to).first();
  return {
    createdOrders: Number(result?.created_orders || 0),
    receiptOrders: Number(result?.receipt_orders || 0),
    shippedOrders: Number(result?.shipped_orders || 0),
    unprocessedOrders: Number(result?.unprocessed_orders || 0)
  };
}

async function buildReportData(env, from, to) {
  const salesResult = await env.DB.prepare(`
    SELECT
      'sale' AS row_type,
      '' AS adjustment_type,
      0 AS adjustment_amount,
      COALESCE(o.order_date, date(o.created_at, '+7 hours')) AS order_date,
      o.created_at,
      o.order_number,
      o.platform,
      o.total_amount,
      o.payment_method,
      o.order_status,
      COALESCE(o.refund_amount, 0) AS refund_amount,
      COALESCE(o.refund_status, 'none') AS refund_status,
      COALESCE(o.stock_returned, 0) AS stock_returned,
      sh.tracking_number,
      sh.tracking_received_at,
      sh.shipping_status,
      sh.shipped_at,
      sh.delivered_at,
      oi.id AS item_id,
      oi.product_id,
      oi.sku,
      oi.product_name,
      oi.variant,
      COALESCE(oi.quantity, 0) AS quantity,
      COALESCE(oi.unit_price, 0) AS unit_price,
      COALESCE(oi.subtotal, 0) AS subtotal,
      '' AS event_date
    FROM orders o
    LEFT JOIN order_items oi ON oi.order_id = o.id
    LEFT JOIN shipments sh ON sh.order_id = o.id
    WHERE o.deleted_at IS NULL
      AND (
        COALESCE(o.order_date, date(o.created_at, '+7 hours')) BETWEEN ? AND ?
        OR date(sh.tracking_received_at, '+7 hours') BETWEEN ? AND ?
        OR date(sh.shipped_at, '+7 hours') BETWEEN ? AND ?
      )
    ORDER BY
      COALESCE(o.order_date, date(o.created_at, '+7 hours')) ASC,
      o.id ASC,
      oi.id ASC
  `).bind(from, to, from, to, from, to).all();

  const adjustmentResult = await env.DB.prepare(`
    SELECT
      'adjustment' AS row_type,
      'refund' AS adjustment_type,
      COALESCE(o.refund_amount, 0) AS adjustment_amount,
      date(o.refund_processed_at, '+7 hours') AS order_date,
      o.created_at,
      o.order_number,
      o.platform,
      o.total_amount,
      o.payment_method,
      o.order_status,
      COALESCE(o.refund_amount, 0) AS refund_amount,
      COALESCE(o.refund_status, 'none') AS refund_status,
      COALESCE(o.stock_returned, 0) AS stock_returned,
      '' AS tracking_number,
      NULL AS tracking_received_at,
      '' AS shipping_status,
      NULL AS shipped_at,
      NULL AS delivered_at,
      NULL AS item_id,
      NULL AS product_id,
      '' AS sku,
      'Refund' AS product_name,
      '' AS variant,
      0 AS quantity,
      0 AS unit_price,
      0 AS subtotal,
      date(o.refund_processed_at, '+7 hours') AS event_date
    FROM orders o
    WHERE o.deleted_at IS NULL
      AND COALESCE(o.refund_amount, 0) > 0
      AND o.refund_processed_at IS NOT NULL
      AND date(o.refund_processed_at, '+7 hours') BETWEEN ? AND ?

    UNION ALL

    SELECT
      'adjustment' AS row_type,
      'cancelled' AS adjustment_type,
      COALESCE(o.total_amount, 0) AS adjustment_amount,
      date(o.cancelled_at, '+7 hours') AS order_date,
      o.created_at,
      o.order_number,
      o.platform,
      o.total_amount,
      o.payment_method,
      'cancelled' AS order_status,
      COALESCE(o.refund_amount, 0) AS refund_amount,
      COALESCE(o.refund_status, 'none') AS refund_status,
      COALESCE(o.stock_returned, 0) AS stock_returned,
      '' AS tracking_number,
      NULL AS tracking_received_at,
      '' AS shipping_status,
      NULL AS shipped_at,
      NULL AS delivered_at,
      NULL AS item_id,
      NULL AS product_id,
      '' AS sku,
      'Pembatalan' AS product_name,
      '' AS variant,
      0 AS quantity,
      0 AS unit_price,
      0 AS subtotal,
      date(o.cancelled_at, '+7 hours') AS event_date
    FROM orders o
    WHERE o.deleted_at IS NULL
      AND LOWER(COALESCE(o.order_status, '')) = 'cancelled'
      AND o.cancelled_at IS NOT NULL
      AND date(o.cancelled_at, '+7 hours') BETWEEN ? AND ?
      AND COALESCE(o.refund_amount, 0) = 0

    ORDER BY event_date ASC, order_number ASC
  `).bind(from, to, from, to).all();

  const summary = await env.DB.prepare(`
    SELECT
      (
        SELECT COUNT(*)
        FROM orders
        WHERE deleted_at IS NULL
          AND COALESCE(order_date, date(created_at, '+7 hours')) BETWEEN ? AND ?
      ) AS order_count,

      (
        SELECT COALESCE(SUM(total_amount), 0)
        FROM orders
        WHERE deleted_at IS NULL
          AND LOWER(COALESCE(order_status, '')) != 'cancelled'
          AND COALESCE(order_date, date(created_at, '+7 hours')) BETWEEN ? AND ?
      ) AS revenue,

      (
        SELECT COALESCE(SUM(refund_amount), 0)
        FROM orders
        WHERE deleted_at IS NULL
          AND refund_processed_at IS NOT NULL
          AND date(refund_processed_at, '+7 hours') BETWEEN ? AND ?
      ) AS refund_amount,

      (
        SELECT COUNT(DISTINCT o.id)
        FROM orders o
        INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL
          AND LOWER(COALESCE(o.order_status, '')) != 'cancelled'
          AND sh.shipped_at IS NOT NULL
          AND date(sh.shipped_at, '+7 hours') BETWEEN ? AND ?
      ) AS shipped_orders,

      (
        SELECT COUNT(DISTINCT o.id)
        FROM orders o
        INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL
          AND sh.tracking_received_at IS NOT NULL
          AND date(sh.tracking_received_at, '+7 hours') BETWEEN ? AND ?
      ) AS receipt_orders,

      (
        SELECT COUNT(*)
        FROM orders
        WHERE deleted_at IS NULL
          AND LOWER(COALESCE(order_status, 'new')) = 'new'
          AND COALESCE(order_date, date(created_at, '+7 hours')) BETWEEN ? AND ?
      ) AS unprocessed_orders,

      (
        SELECT COALESCE(SUM(oi.quantity), 0)
        FROM orders o
        INNER JOIN order_items oi ON oi.order_id = o.id
        INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL
          AND LOWER(COALESCE(o.order_status, '')) != 'cancelled'
          AND sh.shipped_at IS NOT NULL
          AND date(sh.shipped_at, '+7 hours') BETWEEN ? AND ?
      ) AS shipped_quantity,

      (
        SELECT COALESCE(SUM(oi.quantity), 0)
        FROM orders o
        INNER JOIN order_items oi ON oi.order_id = o.id
        INNER JOIN shipments sh ON sh.order_id = o.id
        WHERE o.deleted_at IS NULL
          AND LOWER(COALESCE(o.order_status, '')) = 'shipped'
          AND sh.delivered_at IS NULL
      ) AS in_transit_quantity,

      (
        SELECT COUNT(*)
        FROM orders
        WHERE deleted_at IS NULL
      ) AS total_orders

  `).bind(
    from, to,
    from, to,
    from, to,
    from, to,
    from, to,
    from, to,
    from, to
  ).first();

  const refundAmount = Number(summary?.refund_amount || 0);
  const revenue = Number(summary?.revenue || 0);

  const rows = [
    ...(salesResult.results || []),
    ...(adjustmentResult.results || [])
  ].sort((a, b) =>
    String(a.order_date || '').localeCompare(String(b.order_date || '')) ||
    String(a.order_number || '').localeCompare(String(b.order_number || '')) ||
    (a.row_type === 'adjustment' ? 1 : -1)
  );

  return {
    rows,
    summary: {
      orderCount: Number(summary?.order_count || 0),
      revenue,
      refunds: refundAmount,
      refundAmount,
      cancellationAmount: 0,
      netRevenue: revenue - refundAmount,
      shippedOrders: Number(summary?.shipped_orders || 0),
      receiptOrders: Number(summary?.receipt_orders || 0),
      unprocessedOrders: Number(summary?.unprocessed_orders || 0),
      shippedQuantity: Number(summary?.shipped_quantity || 0),
      inTransitQuantity: Number(summary?.in_transit_quantity || 0),
      totalOrders: Number(summary?.total_orders || 0)
    }
  };
}


async function api(request, env, path) {
  const method = request.method;

  if (method === "GET" && path === "/api/health") {
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      return json({ success: true, app: "Capstify-Admin Z", database: "connected" });
    } catch (error) {
      console.error("D1 health check failed:", error);
      return json({ success: false, app: "Capstify-Admin Z", database: "disconnected" }, 503);
    }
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
    await ensureOrderDateSchema(env);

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
        const legacyDeducted = ["packed", "shipped", "delivered", "completed"].includes(String(row.order_status || "").toLowerCase()) ? 1 : 0;
        const values = columns.map(c => {
          if (row[c] !== undefined && row[c] !== null) return row[c];
          if (c === "payment_method") return "non_cod";
          if (c === "stock_deducted") return legacyDeducted;
          if (c === "refund_amount") return 0;
          if (c === "refund_status") return "none";
          if (c === "stock_returned") return 0;
          return null;
        });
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
  const user = await currentUser(request, env);
  if (!user) {
    return json({ success: false, message: "Sesi login berakhir. Silakan login kembali." }, 401);
  }
  await ensureAddonSchema(env);
  await ensureOrderDateSchema(env);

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
      SELECT id, sku, name, stock, created_at
      FROM products ORDER BY id DESC
    `).all();
    return json({ success: true, products: result.results || [] });
  }

  if (method === "POST" && path === "/api/products") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const p = validProduct(b);
    if (p.error) return json({ success: false, message: p.error }, 400);

    const duplicate = await env.DB.prepare(
      "SELECT id FROM products WHERE lower(trim(name)) = lower(trim(?)) LIMIT 1"
    ).bind(p.name).first();
    if (duplicate) return json({ success: false, message: "Nama produk sudah ada di katalog. Gunakan produk yang tersedia agar tidak tercatat dua kali." }, 409);

    try {
      const requestedCode = typeof b.sku === "string" ? b.sku.trim() : "";
      const productCode = requestedCode || `AUTO-${Date.now()}-${randomHex(3)}`;
      const result = await env.DB.prepare(`
        INSERT INTO products (sku, name, variant, price, stock)
        VALUES (?, ?, '', 0, ?)
      `).bind(productCode, p.name, p.stock).run();

      const id = Number(result.meta?.last_row_id || 0);
      const statements = [
        env.DB.prepare(`
          INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          VALUES (?, 'create', 'product', ?, ?)
        `).bind(user.id, id || null, `Menambahkan produk ${p.name}`)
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
        return json({ success: false, message: "Produk gagal ditambahkan karena terjadi duplikasi data. Coba lagi." }, 409);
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
      const old = await env.DB.prepare("SELECT id, sku FROM products WHERE id = ?")
        .bind(id).first();
      if (!old) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
      // Edit produk hanya mengubah metadata. Stok dikelola melalui transaksi stok
      // khusus agar nilai stok lama dari form tidak pernah menimpa transaksi baru.
      const p = validProduct({ ...b, stock: 0 });
      if (p.error) return json({ success: false, message: p.error }, 400);
      const requestedCode = typeof b.sku === "string" ? b.sku.trim() : "";
      const productCode = requestedCode || (String(old.sku || "").startsWith("AUTO-") ? old.sku : `AUTO-${Date.now()}-${randomHex(3)}`);

      try {
        const statements = [
          env.DB.prepare("UPDATE products SET sku = ?, name = ? WHERE id = ?").bind(productCode, p.name, id)
        ];
        statements.push(env.DB.prepare(`
          INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          VALUES (?, 'update', 'product', ?, ?)
        `).bind(user.id, id, `Memperbarui produk ${p.name}`));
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
      const product = await env.DB.prepare("SELECT id, name FROM products WHERE id = ?")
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
        `).bind(user.id, id, `Menghapus produk ${product.name}`),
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
    const product = await env.DB.prepare("SELECT id, name, stock FROM products WHERE id = ?").bind(id).first();
    if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
    const oldStock = Number(product.stock), delta = target - oldStock;
    if (delta === 0) return json({ success: true, message: "Stok sudah sesuai. Tidak ada perubahan." });
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE products SET stock = ? WHERE id = ? AND stock = ?").bind(target, id, oldStock),
      env.DB.prepare(`INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes)
        SELECT ?, ?, ?, 'ATUR STOK', ? WHERE changes() = 1`)
        .bind(id, delta > 0 ? "in" : "out", Math.abs(delta), notes || `Stok fisik disesuaikan dari ${oldStock} menjadi ${target}`),
      env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
        SELECT ?, 'stock_set', 'product', ?, ? WHERE changes() = 1`)
        .bind(user.id, id, `Atur stok ${product.name}: ${oldStock} menjadi ${target}`)
    ]);
    if (Number(results?.[0]?.meta?.changes || 0) !== 1)
      return json({ success: false, message: "Stok berubah karena transaksi lain. Muat ulang stok lalu coba atur kembali." }, 409);
    return json({ success: true, message: `Stok ${product.name} berhasil diatur menjadi ${target}.` });
  }

  // APK: ambil pesanan website secara bertahap agar riwayat tidak terpotong.
  if (method === "GET" && path === "/api/apk/orders") {
    await ensureOrderDateSchema(env);
    const url = new URL(request.url);
    const requestedLimit = Number.parseInt(url.searchParams.get("limit") || "100", 10);
    const limit = Number.isFinite(requestedLimit)
      ? Math.min(100, Math.max(1, requestedLimit))
      : 100;
    const rawBeforeId = url.searchParams.get("beforeId");
    const beforeId = rawBeforeId == null ? null : Number(rawBeforeId);

    if (beforeId !== null && (!Number.isSafeInteger(beforeId) || beforeId <= 0)) {
      return json({ success: false, message: "Cursor pesanan tidak valid." }, 400);
    }

    const beforeClause = beforeId === null ? "" : "AND o.id < ?";
    const statement = env.DB.prepare(`
      SELECT o.id, o.order_number, o.platform, o.customer_name, o.customer_phone,
             o.shipping_address, o.total_amount, o.payment_method, o.order_status, COALESCE(o.refund_amount,0) AS refund_amount, COALESCE(o.stock_returned,0) AS stock_returned,
             COALESCE(o.order_date, date(o.created_at, '+7 hours')) AS order_date,
             o.created_at, sh.tracking_received_at, sh.shipped_at, sh.delivered_at,
             COALESCE(sh.courier, '') AS courier,
             COALESCE(sh.tracking_number, '') AS tracking_number,
             COALESCE(sh.notes, '') AS shipping_notes,
             COALESCE(GROUP_CONCAT(oi.product_name || CASE WHEN COALESCE(oi.variant,'') = '' THEN '' ELSE ' - ' || oi.variant END, ', '), '') AS product,
             COALESCE(SUM(oi.quantity), 0) AS quantity,
             COUNT(oi.id) AS item_count,
             COALESCE(json_group_array(json_object('productId', oi.product_id, 'productName', oi.product_name, 'quantity', oi.quantity, 'totalPrice', oi.subtotal)), '[]') AS items_json
      FROM orders o
      LEFT JOIN shipments sh ON sh.order_id = o.id
      LEFT JOIN order_items oi ON oi.order_id = o.id
      WHERE o.deleted_at IS NULL
        ${beforeClause}
      GROUP BY o.id
      ORDER BY o.id DESC
      LIMIT ?
    `);
    const query = beforeId === null
      ? statement.bind(limit + 1)
      : statement.bind(beforeId, limit + 1);
    const result = await query.all();
    const rows = result.results || [];
    const hasMore = rows.length > limit;
    const orders = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = orders.length ? Number(orders[orders.length - 1].id) : null;

    return json({ success: true, orders, hasMore, nextCursor });
  }

  // APK: catat pesanan multi-produk. Detail pengiriman diisi terpisah saat pesanan dikemas.
  if (method === "POST" && path === "/api/apk/orders") {
    await ensureOrderDateSchema(env);
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);

    const orderNumber = String(b.orderNumber || "").trim().slice(0, 80);
    const platformInput = String(b.platform || "").trim();
    const platform = ({ "Web": "Website", "Website": "Website", "TikTok": "TikTok Shop", "TikTok Shop": "TikTok Shop", "Shopee": "Shopee" })[platformInput];
    const orderDate = normalizeOrderDate(b.orderDate);
    const paymentMethod = String(b.paymentMethod || "non_cod").toLowerCase();
    const payment = b.paymentStatus === "paid" ? "paid" : "unpaid";
    const rawItems = Array.isArray(b.items) ? b.items : (b.productId ? [{ productId: b.productId, quantity: b.quantity, totalPrice: b.totalPrice }] : []);
    if (!orderNumber || !platform || !orderDate || !["cod", "non_cod"].includes(paymentMethod) || !rawItems.length || rawItems.length > 30) {
      return json({ success: false, message: "Nomor pesanan, platform, tanggal, pembayaran, dan minimal satu produk wajib diisi." }, 400);
    }

    const normalized = [];
    let total = 0;
    for (const item of rawItems) {
      const quantity = Number(item.quantity);
      const lineTotal = Number(item.totalPrice ?? item.price);
      if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > 100000 || !Number.isSafeInteger(lineTotal) || lineTotal < 0 || lineTotal > 1000000000000) {
        return json({ success: false, message: "Jumlah atau total harga produk tidak valid." }, 400);
      }
      let product = null;
      const productId = Number(item.productId || 0);
      if (Number.isSafeInteger(productId) && productId > 0) {
        product = await env.DB.prepare("SELECT id, sku, name, variant, stock FROM products WHERE id = ?").bind(productId).first();
      } else {
        const productName = String(item.productName || item.name || "").trim().slice(0, 150);
        if (!productName) return json({ success: false, message: "Nama produk wajib diisi." }, 400);
        product = await env.DB.prepare("SELECT id, sku, name, variant, stock FROM products WHERE lower(trim(name)) = lower(trim(?)) LIMIT 1").bind(productName).first();
        if (!product) {
          const sku = `AUTO-${Date.now()}-${randomHex(3)}`;
          const created = await env.DB.prepare("INSERT INTO products (sku, name, variant, price, stock) VALUES (?, ?, '', 0, 0)").bind(sku, productName).run();
          product = { id: Number(created.meta?.last_row_id || 0), sku, name: productName, variant: "", stock: 0 };
        }
      }
      if (!product?.id) return json({ success: false, message: "Produk tidak ditemukan atau gagal dibuat." }, 404);
      total += lineTotal;
      if (!Number.isSafeInteger(total) || total > 1000000000000) return json({ success: false, message: "Total pesanan tidak valid." }, 400);
      normalized.push({ product, quantity, lineTotal });
    }

    // Nomor pesanan unik juga menjadi kunci idempotensi jika jaringan terputus setelah tersimpan.
    const existing = await env.DB.prepare("SELECT id, order_status FROM orders WHERE order_number = ? LIMIT 1").bind(orderNumber).first();
    if (existing) return json({ success: false, message: "Nomor pesanan sudah pernah digunakan." }, 409);

    try {
      const statements = [
        env.DB.prepare(`INSERT INTO orders (order_number, platform, customer_name, customer_phone, shipping_address, total_amount, payment_status, payment_method, stock_deducted, order_status, order_date)
          VALUES (?, ?, '', '', '', ?, ?, ?, 0, 'new', ?)`)
          .bind(orderNumber, platform, total, payment, paymentMethod, orderDate),
        env.DB.prepare(`INSERT INTO shipments (order_id, courier, tracking_number, shipping_status)
          SELECT id, '', '', 'pending' FROM orders WHERE order_number = ?`).bind(orderNumber),
        ...normalized.map(x => env.DB.prepare(`INSERT INTO order_items (order_id, product_id, sku, product_name, variant, quantity, unit_price, subtotal)
          SELECT id, ?, ?, ?, ?, ?, ?, ? FROM orders WHERE order_number = ?`)
          .bind(x.product.id, x.product.sku || '', x.product.name, x.product.variant || '', x.quantity, x.lineTotal, x.lineTotal, orderNumber)),
        env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          SELECT ?, 'create', 'order', id, ? FROM orders WHERE order_number = ?`)
          .bind(user.id, `Mencatat pesanan ${orderNumber} dari ${platform}`, orderNumber)
      ];
      await env.DB.batch(statements);
      const saved = await env.DB.prepare("SELECT id FROM orders WHERE order_number = ?").bind(orderNumber).first();
      if (!saved) return json({ success: false, message: "Pesanan gagal disimpan." }, 500);
      return json({ success: true, orderId: Number(saved.id), orderStatus: "new", message: "Pesanan berhasil dicatat dengan status Belum Diproses. Mulai pengemasan untuk mengubah status." }, 201);
    } catch (e) {
      if (String(e).toLowerCase().includes("unique")) return json({ success: false, message: "Nomor pesanan sudah pernah digunakan." }, 409);
      console.error(e);
      return json({ success: false, message: "Gagal menyimpan pesanan." }, 500);
    }
  }

  if (method === "POST" && path === "/api/orders") {
    const b = await readBody(request);
    if (!b) return json({ success: false, message: "Data tidak valid." }, 400);
    const orderNumber = String(b.orderNumber || "").trim().slice(0, 80);
    const platform = String(b.platform || "").trim();
    const paymentStatus = String(b.paymentStatus || "unpaid").toLowerCase();
    const paymentMethod = String(b.paymentMethod || "non_cod").toLowerCase();
    const trackingNumber = String(b.trackingNumber || "").trim().slice(0, 100);
    const items = Array.isArray(b.items) ? b.items : [];
    if (!orderNumber || !["Website", "TikTok Shop", "Shopee"].includes(platform) || !items.length || items.length > 30 || !["unpaid", "paid"].includes(paymentStatus) || !["cod", "non_cod"].includes(paymentMethod)) {
      return json({ success: false, message: "Nomor pesanan, platform, metode pembayaran, dan minimal satu produk wajib diisi." }, 400);
    }
    const normalized = [];
    let total = 0;
    for (const item of items) {
      const quantity = Number(item.quantity);
      const lineTotal = Number(item.totalPrice ?? item.price);
      if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > 100000 || !Number.isSafeInteger(lineTotal) || lineTotal < 0 || lineTotal > 1000000000000)
        return json({ success: false, message: "Jumlah atau total harga produk tidak valid." }, 400);
      let product = null;
      const productId = Number(item.productId || 0);
      if (Number.isSafeInteger(productId) && productId > 0) {
        product = await env.DB.prepare("SELECT id, sku, name, variant FROM products WHERE id = ?").bind(productId).first();
      } else {
        const productName = String(item.productName || item.name || "").trim().slice(0, 150);
        if (!productName) return json({ success: false, message: "Nama produk wajib diisi." }, 400);
        product = await env.DB.prepare("SELECT id, sku, name, variant FROM products WHERE lower(trim(name)) = lower(trim(?)) LIMIT 1").bind(productName).first();
        if (!product) {
          const sku = `AUTO-${Date.now()}-${randomHex(3)}`;
          const created = await env.DB.prepare("INSERT INTO products (sku, name, variant, price, stock) VALUES (?, ?, '', 0, 0)").bind(sku, productName).run();
          product = { id: Number(created.meta?.last_row_id || 0), sku, name: productName, variant: "" };
        }
      }
      if (!product?.id) return json({ success: false, message: "Produk tidak ditemukan atau gagal dibuat." }, 404);
      total += lineTotal;
      if (!Number.isSafeInteger(total) || total > 1000000000000) return json({ success: false, message: "Total pesanan tidak valid." }, 400);
      normalized.push({ product, quantity, lineTotal });
    }
    try {
      const statements = [
        env.DB.prepare(`INSERT INTO orders (order_number, platform, customer_name, total_amount, payment_status, payment_method, stock_deducted, order_status)
          VALUES (?, ?, '', ?, ?, ?, 0, 'new')`).bind(orderNumber, platform, total, paymentStatus, paymentMethod),
        env.DB.prepare(`INSERT INTO shipments (order_id, tracking_number, shipping_status)
          SELECT id, ?, 'pending' FROM orders WHERE order_number = ?`).bind(trackingNumber || null, orderNumber),
        ...normalized.map(x => env.DB.prepare(`INSERT INTO order_items (order_id, product_id, sku, product_name, variant, quantity, unit_price, subtotal)
          SELECT id, ?, ?, ?, ?, ?, ?, ? FROM orders WHERE order_number = ?`)
          .bind(x.product.id, x.product.sku || '', x.product.name, x.product.variant || '', x.quantity, x.lineTotal, x.lineTotal, orderNumber)),
        env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
          SELECT ?, 'create', 'order', id, ? FROM orders WHERE order_number = ?`)
          .bind(user.id, `Mencatat pesanan ${orderNumber} dari ${platform}`, orderNumber)
      ];
      await env.DB.batch(statements);
      return json({ success: true, message: "Pesanan berhasil dicatat. Produk baru otomatis ditambahkan ke katalog; stok belum berubah sampai pesanan dikemas." }, 201);
    } catch (error) {
      if (String(error).toLowerCase().includes("unique")) return json({ success: false, message: "Nomor pesanan sudah pernah digunakan." }, 409);
      console.error(error);
      return json({ success: false, message: "Gagal menyimpan pesanan." }, 500);
    }
  }


  const refundMatch = path.match(/^\/api\/orders\/(\d+)\/refund$/);
  if (method === "POST" && refundMatch) {
    const orderId = Number(refundMatch[1]);
    const b = await readBody(request);
    const refundAmount = Number(b?.refundAmount);
    const returnStock = b?.returnStock === true;
    if (!Number.isSafeInteger(orderId) || orderId < 1 ||
        !Number.isSafeInteger(refundAmount) || refundAmount < 1 || refundAmount > 1000000000000) {
      return json({ success: false, message: "Nominal pengurang pendapatan harus berupa angka rupiah bulat lebih dari 0." }, 400);
    }
    const order = await env.DB.prepare(`
      SELECT id, order_number, total_amount, order_status, refund_amount,
             COALESCE(stock_returned,0) AS stock_returned,
             COALESCE(stock_deducted,0) AS stock_deducted, deleted_at
      FROM orders WHERE id = ?
    `).bind(orderId).first();
    if (!order || order.deleted_at) return json({ success: false, message: "Pesanan tidak ditemukan." }, 404);
    const status = String(order.order_status || "").toLowerCase();
    if (!["shipped", "delivered", "completed"].includes(status)) {
      return json({ success: false, message: "Refund hanya dapat dicatat untuk pesanan yang sudah dikirim atau selesai." }, 409);
    }
    if (Number(order.refund_amount || 0) > 0) {
      return json({ success: false, message: "Refund pesanan ini sudah pernah dicatat. Nominal tidak dapat dikurangi atau dicatat dua kali." }, 409);
    }
    if (returnStock && Number(order.stock_returned || 0) === 1) {
      return json({ success: false, message: "Stok pesanan ini sudah pernah dikembalikan." }, 409);
    }
    if (returnStock && Number(order.stock_deducted || 0) !== 1) {
      return json({ success: false, message: "Stok pesanan tidak tercatat pernah dipotong, sehingga tidak dapat dikembalikan otomatis." }, 409);
    }
    const items = await env.DB.prepare(`
      SELECT product_id, SUM(quantity) AS quantity FROM order_items
      WHERE order_id = ? AND product_id IS NOT NULL GROUP BY product_id
    `).bind(orderId).all();
    const stockItems = items.results || [];
    if (returnStock && !stockItems.length) return json({ success: false, message: "Rincian produk tidak ditemukan. Stok tidak diubah." }, 409);

    const statements = [
      env.DB.prepare(`
        UPDATE orders SET refund_amount = ?, refund_status = 'full', refund_processed_at = CURRENT_TIMESTAMP,
          stock_returned = CASE WHEN ? = 1 THEN 1 ELSE COALESCE(stock_returned,0) END,
          updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND COALESCE(refund_amount,0) = 0 AND COALESCE(stock_returned,0) = ?
          AND LOWER(COALESCE(order_status,'')) IN ('shipped','delivered','completed')
          AND cancelled_at IS NULL
      `).bind(refundAmount, returnStock ? 1 : 0, orderId, Number(order.stock_returned || 0))
    ];
    if (returnStock) {
      statements.push(env.DB.prepare(`
        UPDATE products SET stock = stock + (
          SELECT SUM(oi.quantity) FROM order_items oi
          WHERE oi.order_id = ? AND oi.product_id = products.id
        )
        WHERE id IN (SELECT product_id FROM order_items WHERE order_id = ? AND product_id IS NOT NULL)
          AND changes() = 1
      `).bind(orderId, orderId));
      statements.push(env.DB.prepare(`
        INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes)
        SELECT oi.product_id, 'in', SUM(oi.quantity), ?, ?
        FROM order_items oi WHERE oi.order_id = ? AND oi.product_id IS NOT NULL
          AND changes() = ?
        GROUP BY oi.product_id
      `).bind(order.order_number, `Stok dikembalikan karena barang refund pesanan ${order.order_number} telah diterima kembali dan layak dijual`, orderId, stockItems.length));
    }
    statements.push(env.DB.prepare(`
      INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
      SELECT ?, 'refund', 'order', ?, ?
      WHERE EXISTS (SELECT 1 FROM orders WHERE id = ? AND refund_amount = ? AND refund_status = 'full' AND refund_processed_at IS NOT NULL)
    `).bind(user.id, orderId, `Refund pesanan ${order.order_number}: pengurang pendapatan Rp${refundAmount}; stok ${returnStock ? "dikembalikan" : "tidak dikembalikan"}`, orderId, refundAmount));
    await env.DB.batch(statements);
    const current = await env.DB.prepare("SELECT refund_amount, refund_status, refund_processed_at, stock_returned FROM orders WHERE id = ?").bind(orderId).first();
    if (Number(current?.refund_amount || 0) !== refundAmount || String(current?.refund_status || "") !== "full" ||
        !current?.refund_processed_at || (returnStock && Number(current?.stock_returned || 0) !== 1)) {
      return json({ success: false, message: "Data pesanan berubah bersamaan. Muat ulang lalu periksa pesanan." }, 409);
    }
    return json({ success: true, message: `Pengurang refund tersimpan. ${returnStock ? "Stok dikembalikan satu kali." : "Stok tidak diubah."}`, refundAmount, refundStatus: "full", stockReturned: Number(current.stock_returned || 0) === 1 });
  }

  const orderStatusMatch = path.match(/^\/api\/orders\/(\d+)\/status$/);
  if (method === "POST" && orderStatusMatch) {
    await ensureOrderDateSchema(env);
    const orderId = Number(orderStatusMatch[1]), b = await readBody(request);
    const nextStatus = b?.status;
    if (!Number.isSafeInteger(orderId) || orderId < 1 || !["processing", "packed", "shipped", "delivered", "completed", "cancelled"].includes(nextStatus))
      return json({ success: false, message: "Status pesanan tidak valid." }, 400);
    const order = await env.DB.prepare("SELECT id, order_number, order_status, stock_deducted, COALESCE(refund_amount,0) AS refund_amount, deleted_at FROM orders WHERE id = ?").bind(orderId).first();
    if (!order || order.deleted_at) return json({ success: false, message: "Pesanan tidak ditemukan atau berada di Tempat Sampah." }, 404);
    const oldStatus = String(order.order_status || "new").toLowerCase();
    const stockDeducted = Number(order.stock_deducted || 0) === 1;
    if (nextStatus === "cancelled" && Number(order.refund_amount || 0) > 0) {
      return json({ success: false, message: "Pesanan sudah memiliki catatan refund. Jangan batalkan agar stok tidak otomatis bertambah; gunakan pencatatan pengembalian stok pada refund jika barang benar-benar kembali dan layak dijual." }, 409);
    }
    if (oldStatus === nextStatus) return json({ success: true, message: "Status pesanan tidak berubah." });
    if (["cancelled", "delivered", "completed"].includes(oldStatus)) return json({ success: false, message: "Pesanan yang sudah dibatalkan atau selesai tidak dapat diubah." }, 400);
    const allowedNext = { new: ["processing", "cancelled"], processing: ["packed", "cancelled"], packed: ["shipped", "cancelled"], shipped: ["delivered", "cancelled"] };
    if (!(allowedNext[oldStatus] || []).includes(nextStatus))
      return json({ success: false, message: "Urutan status tidak valid. Ikuti tahap Belum Diproses → Sedang Diproses → Siap Dikirim → Dalam Perjalanan → Selesai." }, 409);

    const shipping = b?.shipping && typeof b.shipping === "object" ? b.shipping : b;
    const courier = String(shipping?.courier || "").trim().slice(0, 100);
    const trackingNumber = String(shipping?.trackingNumber || "").trim().slice(0, 100);
    const city = String(shipping?.city || "").trim().slice(0, 150);
    const recipient = String(shipping?.recipient || "").trim().slice(0, 150);
    const phone = String(shipping?.phone || "").trim().slice(0, 40);
    const address = String(shipping?.address || "").trim().slice(0, 1000);
    const trackingReceivedDate = normalizeIsoDate(b?.trackingReceivedAt || shipping?.trackingReceivedAt);
    const handoverDate = normalizeIsoDate(b?.shippedAt || shipping?.shippedAt);
    if (nextStatus === "packed" && (!courier || !trackingNumber))
      return json({ success: false, message: "Lengkapi kurir dan nomor resi sebelum pesanan dikemas." }, 400);
    if (nextStatus === "packed" && (b?.trackingReceivedAt || shipping?.trackingReceivedAt) && !trackingReceivedDate)
      return json({ success: false, message: "Tanggal resi tidak valid." }, 400);
    if (nextStatus === "shipped" && (b?.shippedAt || shipping?.shippedAt) && !handoverDate)
      return json({ success: false, message: "Tanggal penyerahan ke logistik tidak valid." }, 400);

    const items = await env.DB.prepare("SELECT product_id, sku, quantity FROM order_items WHERE order_id = ?").bind(orderId).all();
    const stockMap = new Map();
    for (const item of (items.results || [])) {
      const key = Number(item.product_id);
      const entry = stockMap.get(key) || { product_id: key, sku: item.sku, quantity: 0 };
      entry.quantity += Number(item.quantity);
      stockMap.set(key, entry);
    }
    const stockRows = Array.from(stockMap.values());
    if (stockDeducted && !stockRows.length)
      return json({ success: false, message: "Riwayat stok pesanan tidak lengkap. Pembatalan ditahan agar stok tidak salah." }, 409);
    const deductNow = nextStatus === "packed" && !stockDeducted;
    const restoreNow = nextStatus === "cancelled" && stockDeducted;
    if (deductNow && !stockRows.length) return json({ success: false, message: "Rincian produk pesanan tidak ditemukan. Stok tidak diubah." }, 409);

    const statements = [];
    if (deductNow) {
      statements.push(env.DB.prepare(`
        UPDATE orders SET order_status = 'packed', stock_deducted = 1,
          customer_name = ?, customer_phone = ?, shipping_address = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND LOWER(COALESCE(order_status,'new')) = ? AND COALESCE(stock_deducted,0) = 0
          AND NOT EXISTS (
            SELECT 1 FROM (SELECT product_id, SUM(quantity) AS required_qty FROM order_items WHERE order_id = ? GROUP BY product_id) required
            LEFT JOIN products p ON p.id = required.product_id WHERE p.id IS NULL OR p.stock < required.required_qty
          )
      `).bind(recipient, phone, [address, city].filter(Boolean).join(", "), orderId, oldStatus, orderId));
      statements.push(env.DB.prepare(`
        UPDATE products SET stock = stock - (SELECT SUM(oi.quantity) FROM order_items oi WHERE oi.order_id = ? AND oi.product_id = products.id)
        WHERE id IN (SELECT product_id FROM order_items WHERE order_id = ?) AND changes() = 1
      `).bind(orderId, orderId));
      statements.push(env.DB.prepare(`
        INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes)
        SELECT oi.product_id, 'out', SUM(oi.quantity), ?, ? FROM order_items oi
        WHERE oi.order_id = ? AND changes() = ? GROUP BY oi.product_id
      `).bind(order.order_number, `Stok keluar saat pesanan ${order.order_number} mulai dikemas`, orderId, stockRows.length));
    } else if (restoreNow) {
      statements.push(env.DB.prepare(`
        UPDATE orders SET order_status = 'cancelled', cancelled_at = COALESCE(cancelled_at, CURRENT_TIMESTAMP), stock_deducted = 0, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND LOWER(COALESCE(order_status,'new')) = ? AND COALESCE(stock_deducted,0) = 1
      `).bind(orderId, oldStatus));
      statements.push(env.DB.prepare(`
        UPDATE products SET stock = stock + (SELECT SUM(oi.quantity) FROM order_items oi WHERE oi.order_id = ? AND oi.product_id = products.id)
        WHERE id IN (SELECT product_id FROM order_items WHERE order_id = ?) AND changes() = 1
      `).bind(orderId, orderId));
      statements.push(env.DB.prepare(`
        INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes)
        SELECT oi.product_id, 'in', SUM(oi.quantity), ?, ? FROM order_items oi
        WHERE oi.order_id = ? AND changes() = ? GROUP BY oi.product_id
      `).bind(order.order_number, `Stok dikembalikan karena pesanan ${order.order_number} dibatalkan`, orderId, stockRows.length));
    } else {
      statements.push(env.DB.prepare(`UPDATE orders SET order_status = ?, cancelled_at = CASE WHEN ? = 'cancelled' THEN COALESCE(cancelled_at, CURRENT_TIMESTAMP) ELSE cancelled_at END, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND LOWER(COALESCE(order_status,'new')) = ?`).bind(nextStatus, nextStatus, orderId, oldStatus));
    }
    const expectedPreviousChanges = (deductNow || restoreNow) ? stockRows.length : 1;
    statements.push(env.DB.prepare(`
      UPDATE shipments SET shipping_status = ?,
        courier = CASE WHEN ? = 'packed' THEN ? ELSE courier END,
        tracking_number = CASE WHEN ? = 'packed' THEN ? ELSE tracking_number END,
        tracking_received_at = CASE WHEN ? = 'packed' THEN COALESCE(?, tracking_received_at, CURRENT_TIMESTAMP) ELSE tracking_received_at END,
        notes = CASE WHEN ? = 'packed' THEN ? ELSE notes END,
        shipped_at = CASE WHEN ? = 'shipped' THEN COALESCE(?, shipped_at, CURRENT_TIMESTAMP) ELSE shipped_at END,
        delivered_at = CASE WHEN ? IN ('delivered','completed') THEN COALESCE(delivered_at, CURRENT_TIMESTAMP) ELSE delivered_at END
      WHERE order_id = ? AND changes() = ?
    `).bind(["delivered", "completed"].includes(nextStatus) ? "delivered" : nextStatus === "shipped" ? "shipped" : nextStatus === "cancelled" ? "cancelled" : "pending", nextStatus, courier, nextStatus, trackingNumber, nextStatus, jakartaMidnight(trackingReceivedDate), nextStatus, JSON.stringify({ city, recipient, phone, address }), nextStatus, jakartaMidnight(handoverDate), nextStatus, orderId, expectedPreviousChanges));
    statements.push(env.DB.prepare(`INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
      SELECT ?, 'update_status', 'order', ?, ? WHERE changes() = 1`).bind(user.id, orderId, `Status pesanan ${order.order_number}: ${oldStatus} menjadi ${nextStatus}`));
    await env.DB.batch(statements);

    const current = await env.DB.prepare("SELECT order_status, stock_deducted FROM orders WHERE id = ?").bind(orderId).first();
    const expectedDeducted = restoreNow ? 0 : deductNow ? 1 : stockDeducted ? 1 : 0;
    if (String(current?.order_status || "").toLowerCase() !== nextStatus || Number(current?.stock_deducted || 0) !== expectedDeducted)
      return json({ success: false, message: deductNow ? "Stok tidak mencukupi atau status pesanan berubah. Muat ulang lalu coba lagi." : "Status pesanan baru saja berubah. Muat ulang daftar pesanan." }, 409);
    const message = deductNow ? "Pesanan mulai dikemas. Stok berhasil dipotong." : restoreNow ? "Pesanan dibatalkan dan stok berhasil dikembalikan." : nextStatus === "processing" ? "Pesanan masuk tahap Diproses. Stok belum berkurang." : "Status pesanan diperbarui.";
    return json({ success: true, message });
  }

  // Website: daftar pesanan dengan paginasi.
  if (method === "GET" && path === "/api/orders") {
    const url = new URL(request.url);
    const requestedPage = Number.parseInt(url.searchParams.get("page") || "1", 10);
    const requestedLimit = Number.parseInt(url.searchParams.get("limit") || "25", 10);
    const page = Number.isSafeInteger(requestedPage) ? Math.max(1, requestedPage) : 1;
    const limit = Number.isSafeInteger(requestedLimit) ? Math.min(100, Math.max(1, requestedLimit)) : 25;
    const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM orders WHERE deleted_at IS NULL").first();
    const total = Number(count?.total || 0);
    const totalPages = Math.max(1, Math.ceil(total / limit));
    const safePage = Math.min(page, totalPages);
    const result = await env.DB.prepare(`
      SELECT o.id, o.order_number, o.platform, o.total_amount, o.payment_method,
             o.order_status, COALESCE(o.refund_amount,0) AS refund_amount,
             COALESCE(o.refund_status,'none') AS refund_status, COALESCE(o.stock_returned,0) AS stock_returned,
             COALESCE(o.order_date, date(o.created_at, '+7 hours')) AS order_date,
             o.created_at,
             COALESCE(sh.tracking_number, '') AS tracking_number
      FROM orders o
      LEFT JOIN shipments sh ON sh.order_id = o.id
      WHERE o.deleted_at IS NULL
      ORDER BY o.id DESC
      LIMIT ? OFFSET ?
    `).bind(limit, (safePage - 1) * limit).all();
    return json({
      success: true,
      orders: result.results || [],
      page: safePage,
      limit,
      total,
      totalPages
    });
  }

  if (method === "GET" && path === "/api/orders/trash") {
    const result = await env.DB.prepare(`
      SELECT o.id, o.order_number, o.platform, o.total_amount, o.order_status,
             COALESCE(o.order_date, date(o.created_at, '+7 hours')) AS order_date,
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

  if (method === "POST" && path === "/api/reports/google-sheets") {
    await ensureOrderDateSchema(env);
    const b = await readBody(request);
    const from = String(b?.from || "");
    const to = String(b?.to || "");
    const period = String(b?.period || "daily");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || from > to || !["daily", "weekly", "monthly"].includes(period))
      return json({ success: false, message: "Periode laporan tidak valid." }, 400);
    if (!env.REPORT_SCRIPT_URL || !env.REPORT_SCRIPT_TOKEN)
      return json({ success: false, message: "Integrasi Google Sheets belum dikonfigurasi di Cloudflare Worker." }, 503);

    const report = await buildReportData(env, from, to);
    let response;
    try {
      response = await fetch(env.REPORT_SCRIPT_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: env.REPORT_SCRIPT_TOKEN, period, from, to, summary: report.summary, rows: report.rows })
      });
    } catch (error) {
      console.error("Google Sheets request failed:", error);
      return json({ success: false, message: "Tidak dapat terhubung ke Google Apps Script." }, 502);
    }
    let data;
    try { data = await response.json(); }
    catch { return json({ success: false, message: "Google Apps Script mengirim respons yang tidak valid." }, 502); }
    if (!response.ok || data.success !== true)
      return json({ success: false, message: data.message || "Gagal menyimpan laporan ke Google Sheets." }, 502);
    return json({ success: true, message: "Laporan berhasil diperbarui di Google Sheets.", spreadsheetUrl: data.spreadsheetUrl || "" });
  }

  if (method === "GET" && path === "/api/reports/chat") {
    await ensureOrderDateSchema(env);
    const url = new URL(request.url), from = url.searchParams.get("from"), to = url.searchParams.get("to");
    if (!from || !to || !/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || from > to)
      return json({ success: false, message: "Rentang tanggal laporan tidak valid." }, 400);
    const metrics = await buildReportChatMetrics(env, from, to);
    return json({ success: true, from, to, metrics });
  }

  if (method === "GET" && path === "/api/reports") {
    await ensureOrderDateSchema(env);
    const url = new URL(request.url), from = url.searchParams.get("from"), to = url.searchParams.get("to");
    if (!from || !to || !/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || from > to)
      return json({ success: false, message: "Rentang tanggal laporan tidak valid." }, 400);
    const report = await buildReportData(env, from, to);
    return json({ success: true, from, to, summary: report.summary, rows: report.rows });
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
    return json({
      success: false,
      message: "Riwayat pergerakan stok tidak dapat dihapus karena menjadi dasar audit stok. Jika ada kesalahan, buat penyesuaian stok dengan catatan koreksi."
    }, 409);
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
    const product = await env.DB.prepare("SELECT id, name FROM products WHERE id = ?")
      .bind(id).first();
    if (!product) return json({ success: false, message: "Produk tidak ditemukan." }, 404);
    const delta = type === "in" ? qty : -qty;
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE products SET stock = stock + ? WHERE id = ? AND stock + ? >= 0")
        .bind(delta, id, delta),
      env.DB.prepare(`
        INSERT INTO stock_movements (product_id, movement_type, quantity, reference, notes)
        SELECT ?, ?, ?, ?, ? WHERE changes() = 1
      `).bind(id, type, qty, reference || "PENYESUAIAN", notes),
      env.DB.prepare(`
        INSERT INTO activity_logs (user_id, action, entity_type, entity_id, description)
        SELECT ?, 'stock_adjustment', 'product', ?, ? WHERE changes() = 1
      `).bind(user.id, id, `Penyesuaian stok ${product.name}: ${type === "in" ? "+" : "-"}${qty}`)
    ]);
    if (Number(results?.[0]?.meta?.changes || 0) !== 1)
      return json({ success: false, message: type === "out" ? "Stok tidak mencukupi atau berubah karena transaksi lain." : "Stok berubah karena transaksi lain. Coba lagi." }, 409);
    return json({ success: true, message: "Stok berhasil diperbarui." });
  }

  return json({ success: false, message: "Endpoint tidak ditemukan." }, 404);
}

const HTML = `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#08070b">
<title>Capstify-Admin Z</title>
<style>
:root{color-scheme:light;--bg:#f3f6fb;--panel:#ffffff;--panel-alt:#eef5f7;--line:#dce5ed;--muted:#64748b;--text:#172b3a;--accent:#0f9d91;--accent2:#087f78;--danger:#d9485f;--shadow:0 12px 32px rgba(25,48,67,.08)}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:radial-gradient(ellipse at 8% 0%,#e2f3f1 0,transparent 34%),var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Arial,sans-serif;font-size:14px;line-height:1.5}
.hidden{display:none!important}
button,input,select,textarea{font:inherit}
button{cursor:pointer;transition:transform .16s ease,background .16s ease,border-color .16s ease,box-shadow .16s ease}
button:hover:not(:disabled){transform:translateY(-1px)}button:disabled{opacity:.55;cursor:not-allowed}
.auth-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:radial-gradient(ellipse at 15% 12%,rgba(255,79,163,.18),transparent 38%),radial-gradient(ellipse at 90% 88%,rgba(190,24,93,.14),transparent 34%),#08070b;color:#fff}
.auth-card{width:100%;max-width:440px;background:linear-gradient(155deg,rgba(25,20,29,.98),rgba(13,12,17,.98));border:1px solid rgba(255,79,163,.3);border-radius:25px;padding:34px;box-shadow:0 28px 85px rgba(0,0,0,.55),0 0 35px rgba(255,79,163,.08)}
.logo{background:linear-gradient(145deg,#ff68b3,#d82d83);border:0;border-radius:17px;display:grid;place-items:center;color:#fff;box-shadow:0 8px 22px rgba(255,79,163,.25)}.brand-icon{background:linear-gradient(145deg,#0f9d91,#087f78);border:0;border-radius:17px;display:grid;place-items:center;color:#fff;box-shadow:0 8px 18px rgba(15,157,145,.22)}
.logo{width:54px;height:54px;font-size:26px;margin-bottom:24px}
h1{font-size:24px;letter-spacing:-.5px;margin:0 0 8px;font-weight:760}
.sub{font-size:13px;color:#b9aeb9;line-height:1.7;margin:0 0 25px}
#authWrap h1{color:#fff}
#authWrap label{color:#eadde7}
#authWrap input{background:#100e14;border:1px solid #40303d;color:#fff}
#authWrap input::placeholder{color:#8e7d8b}
#authWrap input:focus{border-color:#ff4fa3;box-shadow:0 0 0 3px rgba(255,79,163,.16);background:#151019}
#authWrap .primary{border-color:#f34b9c;background:linear-gradient(135deg,#ff68b3,#d82d83);box-shadow:0 7px 20px rgba(255,79,163,.2)}
#authWrap .primary:hover:not(:disabled){background:linear-gradient(135deg,#ff82c0,#c91e73)}
#authWrap .message{color:#ff9ac9}
label{display:block;font-size:12px;font-weight:650;color:#42576a;margin:15px 0 7px}
input,select,textarea{width:100%;padding:12px 13px;background:#f8fafc;border:1px solid #d8e2e9;border-radius:11px;color:#172b3a;outline:none;transition:border-color .15s,box-shadow .15s}
input::placeholder,textarea::placeholder{color:#94a3b8}
input:focus,select:focus,textarea:focus{border-color:#0f9d91;box-shadow:0 0 0 3px rgba(15,157,145,.12);background:#fff}
.primary{padding:11px 16px;border:1px solid var(--accent);border-radius:11px;background:linear-gradient(135deg,#10a99b,#087f78);color:#fff;font-weight:700;box-shadow:0 5px 12px rgba(15,157,145,.18)}
.primary:hover:not(:disabled){background:linear-gradient(135deg,#0d9488,#066d67);box-shadow:0 8px 18px rgba(15,157,145,.24)}
.full{width:100%;margin-top:22px;min-height:46px}
.secondary,.logout{border:1px solid #d7e2e8;background:#fff;color:#426071;padding:9px 13px;border-radius:10px;font-size:12px;font-weight:650}
.secondary:hover:not(:disabled),.logout:hover:not(:disabled){background:#edf7f6;border-color:#a8d8d3;color:#087f78}
.message{font-size:13px;line-height:1.5;margin-top:15px;color:var(--danger);min-height:18px}
.app{display:block;min-height:100vh}
.sidebar{display:none}
.brand{display:flex;align-items:center;gap:11px;padding:4px 8px 25px}
.brand-icon{width:40px;height:40px;font-size:21px}
.brand strong{font-size:14px}.brand small{display:block;color:var(--muted);font-size:10px;margin-top:4px}
.nav-title{font-size:10px;color:#7c929f;padding:12px 10px 9px;letter-spacing:1px}
.nav{width:100%;display:flex;gap:10px;text-align:left;padding:12px 13px;margin:3px 0;border:0;border-radius:11px;background:transparent;color:#526879;font-size:13px;font-weight:600}
.nav:hover{background:#eef7f6;color:#087f78}.nav.active{background:#e4f5f2;color:#087f78}
.main{min-width:0;padding:30px;max-width:1600px;margin:0 auto}
.header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:26px;padding:19px 22px;background:rgba(255,255,255,.94);border:1px solid #e2eaf0;border-radius:18px;box-shadow:var(--shadow)}
.header h1{font-size:23px}.header p{font-size:12px;color:var(--muted);margin:6px 0 0}
.user-area{display:flex;align-items:center;gap:12px;position:relative}.user-name{font-size:12px;color:#526879;font-weight:650}
.menu-trigger{width:43px;height:43px;border:1px solid #dce7eb;border-radius:13px;background:#f5faf9;color:#087f78;font-size:20px;font-weight:bold}
.menu-popup{position:absolute;right:0;top:53px;width:230px;padding:10px;background:#fff;border:1px solid #e0e9ed;border-radius:16px;box-shadow:0 18px 45px rgba(25,48,67,.16);z-index:10}
.menu-popup .nav{margin:3px 0;border:1px solid transparent;border-radius:10px;color:#42576a}.menu-popup .nav:hover,.menu-popup .nav.active{background:#e8f6f4;border-color:#ccebe6;color:#087f78}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px}
.stat,.panel{background:var(--panel);border:1px solid #e2eaf0;border-radius:17px;padding:19px;box-shadow:var(--shadow)}
.stat-icon{font-size:21px;margin-bottom:13px}.stat-label{font-size:12px;color:#718494;font-weight:600}
.stat-value{font-size:26px;font-weight:760;letter-spacing:-.5px;margin-top:8px;overflow-wrap:anywhere;color:#183449}
.stat-note{font-size:10px;color:#8294a2;margin-top:8px}
.revenue{margin-top:15px;background:linear-gradient(120deg,#087f78,#10a99b);border:1px solid #0b9489;color:#fff;border-radius:17px;padding:21px;box-shadow:0 12px 25px rgba(15,157,145,.16)}
.revenue-label{font-size:12px;color:#d8fffa}.revenue-value{font-size:26px;font-weight:760;margin-top:8px}
.bottom-grid{display:grid;grid-template-columns:1fr 1fr;gap:15px;margin-top:15px}
.panel h3{font-size:14px;margin:0 0 12px;color:#1d394d}.panel p{font-size:12px;color:var(--muted);line-height:1.7;margin:0}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:17px}
.section-head h2{font-size:18px;margin:0;letter-spacing:-.2px}
.toolbar{display:flex;gap:10px;margin-bottom:15px}.toolbar input{max-width:360px}
.stock-toolbar{align-items:center;flex-wrap:wrap}.stock-toolbar .stock-select-all{display:flex;align-items:center;gap:8px;margin:0;color:var(--muted);font-size:12px}.stock-toolbar .stock-select-all input{width:16px;height:16px;accent-color:var(--accent)}.stock-check{width:16px;height:16px;accent-color:var(--accent)}
.table-wrap{overflow-x:auto;background:#fff;border:1px solid #e1e9ef;border-radius:13px}
table{width:100%;border-collapse:collapse;min-width:650px}
th,td{text-align:left;padding:14px;border-bottom:1px solid #edf1f4;font-size:12px}
th{color:#718494;font-weight:700;background:#f8fafb}td{color:#30495b}tbody tr:hover{background:#f8fbfb}
.muted{color:var(--muted)}.action{padding:7px 10px;border:1px solid #d3e7e4;border-radius:8px;background:#eff8f7;color:#087f78;font-size:11px;font-weight:650;margin-right:4px}.action:hover{background:#dff2ef}.action.delete{color:var(--danger);background:#fff5f6;border-color:#f4d5da}.empty{text-align:center;color:var(--muted);padding:35px}
.modal-bg{position:fixed;inset:0;background:rgba(17,35,49,.48);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:16px;z-index:5}
.modal{width:100%;max-width:480px;max-height:90vh;overflow:auto;background:#fff;border:1px solid #e1e9ef;border-radius:20px;padding:24px;box-shadow:0 24px 70px rgba(13,35,51,.25)}
.modal h2{font-size:18px;margin:0 0 17px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.modal-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:22px}
.notice{font-size:12px;margin-top:12px;color:var(--danger);line-height:1.5;min-height:18px}
.toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:20;background:#183449;color:#fff;border:1px solid #31566d;padding:12px 17px;border-radius:12px;font-size:13px;box-shadow:0 8px 30px #102a3b33;max-width:90vw}
@media(max-width:900px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){.app{display:block}.main{padding:16px 12px}.menu-popup{width:min(230px,calc(100vw - 28px))}.header{align-items:flex-start;padding:15px}.header h1{font-size:20px}.user-name{display:none}.stats{gap:9px}.stat{padding:14px}.stat-value{font-size:22px}.bottom-grid{grid-template-columns:1fr}.section-head{align-items:flex-start}.form-grid{grid-template-columns:1fr}.toolbar{flex-direction:column}.toolbar input{max-width:none}.auth-card{padding:25px 21px;border-radius:20px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important}}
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
   <div class="user-area"><span id="userName" class="user-name"></span><button id="menuTrigger" class="menu-trigger" type="button" aria-label="Buka menu" aria-expanded="false">☰</button><div id="menuPopup" class="menu-popup hidden"><button class="nav active" data-page="dashboard">🏠 Dashboard</button><button class="nav" data-page="products">🧢 Produk</button><button class="nav" data-page="stock">📦 Atur Stok</button><button class="nav" data-page="orders">🧾 Pesanan</button><button class="nav" data-page="trash">🗑️ Tempat Sampah</button><button class="nav" data-page="reports">📊 Rekap Penjualan</button><button class="nav" data-page="backups">☁️ Backup Data</button><button id="logoutButton" class="logout" type="button" style="width:100%;margin-top:7px">Keluar</button></div></div>
  </header>

  <section id="dashboardPage">
   <div class="stats">
    <div class="stat"><div class="stat-icon">🧾</div><div class="stat-label">Pesanan Hari Ini</div><div id="ordersToday" class="stat-value">—</div><div class="stat-note">Data pesanan masuk hari ini</div></div>
    <div class="stat"><div class="stat-icon">🧢</div><div class="stat-label">Total Produk</div><div id="totalProducts" class="stat-value">—</div><div class="stat-note">Jumlah produk terdaftar</div></div>
    <div class="stat"><div class="stat-icon">📦</div><div class="stat-label">Total Stok</div><div id="totalStock" class="stat-value">—</div><div class="stat-note">Akumulasi stok produk</div></div>
    <div class="stat"><div class="stat-icon">🚚</div><div class="stat-label">Pesanan Diproses</div><div id="pendingShipments" class="stat-value">—</div><div class="stat-note">Belum selesai / dibatalkan</div></div>
   </div>
   <div class="revenue"><div class="revenue-label">Pendapatan Bersih Hari Ini</div><div id="revenueToday" class="revenue-value">Rp0</div></div>
   <div class="bottom-grid">
    <div class="panel"><h3>Status Sistem</h3><p><span class="status">● Database terhubung</span><br><br>Data tersimpan di Cloudflare D1. Gunakan menu Produk untuk mengelola katalog dan stok.</p></div>
    <div class="panel"><h3>Catatan Operasional</h3><p>Pastikan nama produk sudah benar sebelum mencatat pesanan. Perubahan stok akan masuk ke riwayat pergerakan stok.</p></div>
   </div>
    </section>

  <section id="productsPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Produk</h2><p class="muted">Kelola nama produk dan stok fisik.</p></div><button id="addProductButton" class="primary" type="button">＋ Tambah Produk</button></div>
   <div class="toolbar"><input id="productSearch" type="search" placeholder="Cari nama produk..."><button id="refreshProducts" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Kode Produk</th><th>Nama Produk</th><th>Stok</th><th>Aksi</th></tr></thead><tbody id="productsBody"><tr><td colspan="4" class="empty">Memuat produk...</td></tr></tbody></table></div>
  </section>

  <section id="stockPage" class="hidden">
   <div class="section-head"><div><h2>Pergerakan Stok</h2><p class="muted">Riwayat stok masuk dan keluar.</p></div><div><button id="adjustStockButton" class="secondary" type="button">＋ Stok Masuk/Keluar</button> <button id="setStockButton" class="primary" type="button">⚙ Atur Stok Fisik</button></div></div>
   <div class="toolbar"><button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button></div>
    <div class="table-wrap"><table><thead><tr><th>Waktu</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr></thead><tbody id="stockBody"><tr><td colspan="6" class="empty">Memuat riwayat...</td></tr></tbody></table></div>
  </section>

  <section id="ordersPage" class="hidden">
   <div class="section-head"><div><h2>Daftar Pesanan</h2><p class="muted">Catat pesanan dari tiga platform dan proses saat siap.</p></div><button id="addOrderButton" class="primary" type="button">＋ Catat Pesanan</button></div>
   <div class="toolbar"><button id="refreshOrders" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>Nomor</th><th>Tanggal</th><th>Platform</th><th>Pembayaran</th><th>No. Resi</th><th>Total</th><th>Status Pesanan</th><th>Aksi</th></tr></thead><tbody id="ordersBody"><tr><td colspan="8" class="empty">Memuat pesanan...</td></tr></tbody></table></div>
   <div id="ordersPagination" class="toolbar" style="justify-content:space-between;align-items:center;margin-top:12px"><span id="ordersPageInfo" class="muted">Halaman 1</span><div style="display:flex;gap:8px"><button id="ordersPrev" class="secondary" type="button">← Sebelumnya</button><button id="ordersNext" class="secondary" type="button">Berikutnya →</button></div></div>
  </section>

  <section id="trashPage" class="hidden">
   <div class="section-head"><div><h2>Tempat Sampah Pesanan</h2><p class="muted">Pesanan yang dipindahkan ke sini tidak dihitung dalam rekap. Stok tidak berubah.</p></div><button id="refreshTrash" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="table-wrap"><table><thead><tr><th>No. Pesanan</th><th>Tanggal</th><th>Platform</th><th>Total</th><th>Dihapus</th><th>Aksi</th></tr></thead><tbody id="trashBody"><tr><td colspan="3" class="empty">Memuat...</td></tr></tbody></table></div>
  </section>

  <section id="backupsPage" class="hidden">
   <div class="section-head"><div><h2>Backup Google Drive</h2><p class="muted">Backup otomatis setiap hari pukul 02.00 WIB dan bisa dibuat manual kapan saja.</p></div><button id="refreshBackups" class="secondary" type="button">↻ Muat ulang</button></div>
   <div class="panel" style="margin-bottom:15px"><h3>Cadangkan Data Sekarang</h3><p>Salinan data bisnis akan disimpan sebagai file baru di folder Google Drive Capstify Backup. File backup sebelumnya tidak ditimpa.</p><button id="createBackup" class="primary" type="button" style="margin-top:15px;width:100%">☁️ Backup Sekarang</button><div id="backupNotice" class="muted" style="margin-top:12px"></div></div>
   <div class="panel"><h3>Riwayat Backup & Pemulihan</h3><p style="margin-bottom:12px">Pemulihan akan mengganti data bisnis dengan isi backup yang dipilih. Akun admin dan sesi login tidak disentuh. Sistem membuat backup pengaman sebelum pemulihan.</p><div class="table-wrap"><table><thead><tr><th>Nama File</th><th>Jenis</th><th>Status</th><th>Waktu</th><th>Aksi</th></tr></thead><tbody id="backupsBody"><tr><td colspan="5" class="empty">Memuat backup...</td></tr></tbody></table></div></div>
  </section>

  <section id="reportsPage" class="hidden">
   <div class="section-head"><div><h2>Rekap Penjualan</h2><p class="muted">Laporan lengkap tersimpan dan diperbarui di Google Drive.</p></div></div>
   <div class="panel">
    <label>Jenis Rekap</label><select id="reportPeriod"><option value="daily">Harian</option><option value="weekly">Mingguan</option><option value="monthly">Bulanan</option></select>
    <label>Tanggal / Bulan Acuan</label><input id="reportDate" type="date">
    <button id="saveReportDrive" class="primary" type="button" style="margin-top:18px;width:100%">📥 Download Rekap Excel (.xls)</button>
    <button id="generateReportChat" class="secondary" type="button" style="margin-top:10px;width:100%">💬 Generate Laporan Chat</button>
    <p class="muted" id="reportRange" style="margin-top:12px">Pilih periode laporan.</p>
    <p class="muted" style="margin-top:8px">File Excel berisi Ringkasan dan Detail Pesanan sesuai periode yang dipilih.</p>
    <div id="reportSummary" class="muted" style="margin-top:12px"></div>
    <div id="reportChatPreview" class="hidden" style="margin-top:14px;padding:14px;border:1px solid var(--line);border-radius:12px;white-space:pre-wrap;color:var(--text);background:var(--panel)"></div>
    <button id="copyReportChat" class="secondary hidden" type="button" style="margin-top:10px;width:100%">📋 Salin Laporan Chat</button>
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
    <div style="grid-column:1/-1"><label>Kode Produk <span class="muted">(opsional)</span></label><input id="productSku" maxlength="80" placeholder="Boleh dikosongkan"></div>
    <div style="grid-column:1/-1"><label>Nama Produk</label><input id="productName" required maxlength="150" placeholder="Nama produk"></div>
    <div style="grid-column:1/-1"><label>Stok Fisik</label><input id="productStock" type="number" min="0" step="1" required></div>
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
 <div class="form-grid"><div><label>Platform</label><select id="orderPlatform"><option>Website</option><option>TikTok Shop</option><option>Shopee</option></select></div><div><label>Metode Pembayaran</label><select id="orderPaymentMethod"><option value="non_cod">Non-COD</option><option value="cod">COD</option></select></div><div><label>Status Pembayaran</label><select id="orderPayment"><option value="unpaid">Belum dibayar</option><option value="paid">Sudah dibayar</option></select></div></div>
 <datalist id="orderProductOptions"></datalist>
 <div id="orderItems"><div class="order-item"><label>Nama Produk</label><input class="order-product-name" list="orderProductOptions" required maxlength="150" placeholder="Pilih atau ketik nama produk"><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required><label>Total Harga Produk (Rp)</label><input class="order-total-price" type="number" min="0" step="1" required placeholder="Total untuk produk ini"></div></div>
 <button id="addOrderItem" class="secondary" type="button" style="margin-top:12px">＋ Tambah Produk</button>
 <p class="muted" style="margin-top:12px">Harga diisi sebagai total untuk masing-masing produk. Produk yang diketik manual otomatis masuk ke katalog. Stok baru berkurang saat pesanan mulai Dikemas.</p>
 <div id="orderNotice" class="notice"></div><div class="modal-actions"><button id="cancelOrder" class="secondary" type="button">Batal</button><button id="saveOrder" class="primary" type="submit">Simpan Pesanan</button></div>
 </form></div></div>
<div id="shippingModal" class="modal-bg hidden"><div class="modal"><h2>Informasi Pengiriman</h2><p class="muted">Lengkapi informasi berikut sebelum pesanan mulai dikemas.</p><form id="shippingForm"><label>Kurir / Logistik</label><input id="shippingCourier" required maxlength="100" placeholder="Contoh: J&T, JNE, SiCepat"><label>Nomor Resi</label><input id="shippingTracking" required maxlength="100"><label>Tujuan / Kota (opsional)</label><input id="shippingCity" maxlength="150"><label>Nama Penerima (opsional)</label><input id="shippingRecipient" maxlength="150"><label>Nomor HP (opsional)</label><input id="shippingPhone" maxlength="40"><label>Alamat Lengkap (opsional)</label><textarea id="shippingAddress" rows="3" maxlength="1000"></textarea><div id="shippingNotice" class="notice"></div><div class="modal-actions"><button id="cancelShipping" class="secondary" type="button">Batal</button><button id="saveShipping" class="primary" type="submit">Simpan & Mulai Dikemas</button></div></form></div></div>
<div id="toast" class="toast hidden" role="status"></div>

<script defer src="https://cdn.jsdelivr.net/npm/jspdf@2.5.1/dist/jspdf.umd.min.js"></script>
<script defer src="https://cdn.jsdelivr.net/npm/jspdf-autotable@3.8.4/dist/jspdf.plugin.autotable.min.js"></script>
<script>
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let products = [];
  let editingId = null;
  let ordersPage = 1;
  let ordersTotalPages = 1;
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
    // Semua endpoint dashboard harus tetap pada origin Worker yang sama agar
    // cookie HttpOnly capstify_session selalu ikut dikirim oleh browser.
    const target = new URL(path, window.location.origin);
    if (target.origin !== window.location.origin) throw new Error("Alamat API tidak sesuai dengan domain aplikasi.");
    const response = await fetch(target.toString(), {
      method: options.method || "GET",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { "Accept": "application/json", ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined
    });
    const contentType = response.headers.get("content-type") || "";
    let data;
    try {
      if (!contentType.toLowerCase().includes("application/json")) throw new Error("Respons bukan JSON.");
      data = await response.json();
    } catch {
      throw new Error(response.status === 404
        ? "Endpoint API tidak ditemukan pada deployment ini. Periksa URL Worker dan versi source yang diunggah."
        : "Server mengirim respons yang tidak dapat dibaca. Periksa deployment Worker.");
    }
    if (!response.ok || data.success === false) {
      if (response.status === 401 && !["/api/login", "/api/me"].includes(path)) showAuth();
      throw new Error(data.message || ("Permintaan gagal (" + response.status + ")."));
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
    // Cek sesi lebih dulu. Jika masih valid, dashboard langsung dibuka tanpa
    // bergantung pada endpoint status setup atau meminta login ulang.
    try {
      const me = await apiFetch("/api/me");
      if (me?.success && me?.user) {
        enterApp(me.user);
        return;
      }
    } catch (error) {
      if (!/401|sesi|tidak valid/i.test(error?.message || "")) {
        setAuthMessage(error.message || "Tidak dapat memeriksa sesi.");
      }
    }

    try {
      const status = await apiFetch("/api/setup-status");
      if (status.setupRequired) {
        $("loginForm").classList.add("hidden");
        $("setupForm").classList.remove("hidden");
        $("authTitle").textContent = "Buat Administrator";
        $("authSubtitle").textContent = "Konfigurasi awal Capstify-Admin Z";
      } else {
        $("loginForm").classList.remove("hidden");
        $("setupForm").classList.add("hidden");
      }
    } catch (error) {
      $("loginForm").classList.remove("hidden");
      setAuthMessage(error.message || "Tidak dapat menghubungi server.");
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
      await apiFetch("/api/login", {
        method: "POST",
        body: { username: $("loginUsername").value.trim(), password: $("loginPassword").value }
      });
      // Confirm the HttpOnly session cookie is accepted before opening the dashboard.
      const session = await apiFetch("/api/me");
      if (!session?.success || !session?.user) throw new Error("Login berhasil, tetapi sesi belum dapat diverifikasi. Silakan coba lagi.");
      $("loginPassword").value = "";
      setAuthMessage("");
      enterApp(session.user);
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
      products: ["Produk", "Kelola katalog dan stok fisik"],
      stock: ["Pergerakan Stok", "Riwayat stok masuk dan keluar"],
      orders: ["Pesanan", "Catat dan proses pesanan dari semua platform"],
      trash: ["Tempat Sampah Pesanan", "Pulihkan atau hapus permanen pesanan"],
      reports: ["Rekap Penjualan", "Simpan laporan lengkap ke Google Drive"],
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
    $("productsBody").innerHTML = '<tr><td colspan="4" class="empty">Memuat produk...</td></tr>';
    try {
      const data = await apiFetch("/api/products");
      products = data.products || [];
      renderProducts();
    } catch (error) {
      $("productsBody").innerHTML = '<tr><td colspan="4" class="empty">' + escapeHtml(error.message) + '</td></tr>';
    }
  }

  function renderProducts() {
    const query = $("productSearch").value.trim().toLowerCase();
    const filtered = products.filter(p => [p.sku, p.name].some(v => String(v || "").toLowerCase().includes(query)));
    if (!filtered.length) {
      $("productsBody").innerHTML = '<tr><td colspan="4" class="empty">Belum ada produk yang cocok.</td></tr>';
      return;
    }
    $("productsBody").innerHTML = filtered.map(p => \`
      <tr>
        <td>\${escapeHtml(String(p.sku || "").startsWith("AUTO-") ? "-" : (p.sku || "-"))}</td>
        <td>\${escapeHtml(p.name)}</td>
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
    $("productSku").value = product && !String(product.sku || "").startsWith("AUTO-") ? (product.sku || "") : "";
    $("productName").value = product?.name || "";
    $("productStock").value = product?.stock ?? 0;
    $("productStock").previousElementSibling.textContent = product ? "Stok (ubah melalui menu stok)" : "Stok awal";
    $("productStock").disabled = !!product;
    $("productStock").title = product ? "Stok hanya dapat diubah melalui menu penyesuaian stok." : "";
    $("productModal").classList.remove("hidden");
  }

  function closeProductModal() {
    $("productModal").classList.add("hidden");
    $("productStock").disabled = false;
    $("productStock").previousElementSibling.textContent = "Stok awal";
    $("productStock").title = "";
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
    const body = { sku: $("productSku").value, name: $("productName").value };
    if (!editingId) body.stock = Number($("productStock").value);
    try {
      const path = editingId ? "/api/products/" + editingId : "/api/products";
      await apiFetch(path, { method: editingId ? "PUT" : "POST", body });
      const wasEditing = !!editingId;
      closeProductModal();
      showToast(wasEditing ? "Informasi produk berhasil diperbarui. Stok tidak diubah." : "Produk berhasil ditambahkan.");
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
    $("stockBody").innerHTML = '<tr><td colspan="6" class="empty">Memuat riwayat...</td></tr>';
    try {
      const data = await apiFetch("/api/stock-movements");
      const rows = data.movements || [];
      if (!rows.length) {
        $("stockBody").innerHTML = '<tr><td colspan="6" class="empty">Belum ada pergerakan stok.</td></tr>';
        return;
      }
      $("stockBody").innerHTML = rows.map(row => {
        const incoming = row.movement_type === "in";
        const date = row.created_at ? new Date(row.created_at).toLocaleString("id-ID") : "-";
        return \`<tr>
          <td>\${escapeHtml(date)}</td>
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
        products.map(p => \`<option value="\${Number(p.id)}">\${escapeHtml(p.name)} (stok \${number(p.stock)})</option>\`).join("");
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
    select.innerHTML = '<option value="">Pilih produk</option>' + products.map(p => \`<option value="\${Number(p.id)}">\${escapeHtml(p.name)} (stok \${number(p.stock)})</option>\`).join("");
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
  function formatOrderDate(orderDate, createdAt, dateOnly = false){
    const raw=String(orderDate||"");
    if(/^\\d{4}-\\d{2}-\\d{2}$/.test(raw)){
      const [y,m,d]=raw.split("-");
      return dateOnly ? \`\${d}/\${m}/\${y}\` : \`\${d}/\${m}/\${y}\`;
    }
    if(!createdAt)return "-";
    const stamp=String(createdAt);
    const parsed=new Date(stamp.includes("T") ? stamp : stamp.replace(" ","T")+"Z");
    if(Number.isNaN(parsed.getTime()))return "-";
    return new Intl.DateTimeFormat("id-ID",{timeZone:"Asia/Jakarta",day:"2-digit",month:"2-digit",year:"numeric",...(dateOnly?{}:{hour:"2-digit",minute:"2-digit"})}).format(parsed);
  }

    async function loadOrders(page = ordersPage){
    ordersPage = Math.max(1, Number(page) || 1);
    $("ordersBody").innerHTML='<tr><td colspan="8" class="empty">Memuat pesanan...</td></tr>';
    try{
      const d=await apiFetch("/api/orders?page="+ordersPage+"&limit=25");
      const rows=d.orders||[];
      ordersTotalPages=Math.max(1,Number(d.totalPages)||1);
      if(ordersPage>ordersTotalPages){ordersPage=ordersTotalPages;return loadOrders(ordersPage);}
      $("ordersPageInfo").textContent="Halaman "+ordersPage+" dari "+ordersTotalPages+" · "+number(d.total||0)+" pesanan";
      $("ordersPrev").disabled=ordersPage<=1;
      $("ordersNext").disabled=ordersPage>=ordersTotalPages;
      $("ordersPagination").style.display=ordersTotalPages>1?"flex":"none";
      if(!rows.length){$("ordersBody").innerHTML='<tr><td colspan="8" class="empty">Belum ada pesanan. Tekan Catat Pesanan untuk mulai.</td></tr>';return;}
      $("ordersBody").innerHTML=rows.map(o=>{const status=String(o.order_status||"new").toLowerCase(); const label={new:"Belum Diproses",processing:"Sedang Diproses",packed:"Siap Dikirim",shipped:"Dalam Perjalanan",delivered:"Selesai",completed:"Selesai",partially_refunded:"Refund Sebagian",refunded:"Refund Penuh",cancelled:"Dibatalkan"}[status]||status; const refundTag=Number(o.refund_amount||0)>0?" · Refund tercatat "+money(o.refund_amount):""; const method=String(o.payment_method||"non_cod").toLowerCase()==="cod"?"COD":"Non-COD"; const date=formatOrderDate(o.order_date,o.created_at); const actions=status==="new"?\`<button class="action" data-process="\${Number(o.id)}">Mulai Proses</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:status==="processing"?\`<button class="action" data-pack="\${Number(o.id)}">Mulai Dikemas</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:status==="packed"?\`<button class="action" data-ship="\${Number(o.id)}">Tandai Dikirim</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`:status==="shipped"?(\`<button class="action" data-done="\${Number(o.id)}">Selesai</button><button class="action delete" data-cancel="\${Number(o.id)}">Batal</button>\`+(Number(o.refund_amount||0)===0?\`<button class="action" data-refund="\${Number(o.id)}">Catat Refund</button>\`:"")):["delivered","completed"].includes(status)?(Number(o.refund_amount||0)===0?\`<button class="action" data-refund="\${Number(o.id)}">Catat Refund</button>\`:""):""; const badge=status==="cancelled"?"color:#ff7777":status==="delivered"||status==="completed"?"color:#86efac":status==="packed"||status==="shipped"?"color:#c4b5fd":"color:#fcd34d"; return \`<tr><td><strong>\${escapeHtml(o.order_number)}</strong></td><td>\${escapeHtml(date)}</td><td>\${escapeHtml(o.platform)}</td><td><strong>\${method}</strong></td><td>\${escapeHtml(o.tracking_number||"—")}</td><td>\${money(o.total_amount)}</td><td><strong style="\${badge}">\${label}\${refundTag}</strong></td><td>\${actions}<button class="action delete" data-trash="\${Number(o.id)}">Hapus</button></td></tr>\`;}).join("");
      $("ordersBody").querySelectorAll("[data-process]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.process),"processing","Mulai proses pesanan ini? Stok belum berkurang.")));
      $("ordersBody").querySelectorAll("[data-pack]").forEach(b=>b.addEventListener("click",()=>openShippingModal(Number(b.dataset.pack))));
      $("ordersBody").querySelectorAll("[data-ship]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.ship),"shipped","Tandai pesanan sudah dikirim?")));
      $("ordersBody").querySelectorAll("[data-done]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.done),"delivered","Tandai pesanan sudah selesai?")));
      $("ordersBody").querySelectorAll("[data-refund]").forEach(b=>b.addEventListener("click",async()=>{
        const id=Number(b.dataset.refund),raw=prompt("Masukkan nominal pengurang pendapatan untuk refund (gabungkan biaya ongkir/kerugian jika ada). Nominal dicatat satu kali:");
        if(raw===null)return; const amount=Number(String(raw).replace(/[^\\d]/g,""));
        if(!Number.isSafeInteger(amount)||amount<=0||amount>1000000000000){showToast("Nominal pengurang refund tidak valid.");return;}
        const returnStock=confirm("Apakah barang sudah benar-benar diterima kembali dan layak dijual? OK = kembalikan stok satu kali; Cancel = stok tidak berubah.");
        if(!confirm("Simpan pengurang pendapatan Rp"+number(amount)+"? Refund hanya dapat dicatat satu kali."))return;
        try{const r=await apiFetch("/api/orders/"+id+"/refund",{method:"POST",body:{refundAmount:amount,returnStock}});showToast(r.message);await loadOrders(ordersPage);await loadDashboard();await loadProducts();await loadStockMovements();}catch(e){showToast(e.message);}
      }));

      $("ordersBody").querySelectorAll("[data-cancel]").forEach(b=>b.addEventListener("click",()=>changeOrderStatus(Number(b.dataset.cancel),"cancelled","Batalkan pesanan? Jika stok sudah dipotong saat Dikemas, stok akan dikembalikan.")));
      $("ordersBody").querySelectorAll("[data-trash]").forEach(b=>b.addEventListener("click",()=>moveOrderToTrash(Number(b.dataset.trash))));
    }catch(e){$("ordersBody").innerHTML=\`<tr><td colspan="8" class="empty">\${escapeHtml(e.message)}</td></tr>\`;}
  }
  $("ordersPrev").addEventListener("click",()=>{if(ordersPage>1)loadOrders(ordersPage-1);});
  $("ordersNext").addEventListener("click",()=>{if(ordersPage<ordersTotalPages)loadOrders(ordersPage+1);});
  let shippingOrderId=null;
  function openShippingModal(id){shippingOrderId=id;$("shippingForm").reset();$("shippingNotice").textContent="";$("shippingModal").classList.remove("hidden");}
  function closeShippingModal(){$("shippingModal").classList.add("hidden");shippingOrderId=null;}
  $("cancelShipping").addEventListener("click",closeShippingModal);
  $("shippingModal").addEventListener("click",e=>{if(e.target===$("shippingModal"))closeShippingModal();});
  $("shippingForm").addEventListener("submit",async e=>{
    e.preventDefault();if(!shippingOrderId)return;const btn=$("saveShipping");btn.disabled=true;$("shippingNotice").textContent="";
    const shipping={courier:$("shippingCourier").value,trackingNumber:$("shippingTracking").value,city:$("shippingCity").value,recipient:$("shippingRecipient").value,phone:$("shippingPhone").value,address:$("shippingAddress").value};
    try{const r=await apiFetch("/api/orders/"+shippingOrderId+"/status",{method:"POST",body:{status:"packed",shipping}});closeShippingModal();showToast(r.message);await loadOrders(ordersPage);await loadDashboard();await loadProducts();await loadStockMovements();}
    catch(err){$("shippingNotice").textContent=err.message;}finally{btn.disabled=false;}
  });
  async function changeOrderStatus(id,status,question){if(!confirm(question))return;try{const r=await apiFetch(\`/api/orders/\${id}/status\`,{method:"POST",body:{status}});showToast(r.message);await loadOrders(ordersPage);await loadDashboard();await loadProducts();await loadStockMovements();}catch(e){showToast(e.message);}}
  async function moveOrderToTrash(id){if(!confirm("Pindahkan pesanan ini ke Tempat Sampah? Stok tidak akan berubah."))return;try{const r=await apiFetch("/api/orders/"+id+"/trash",{method:"POST",body:{}});showToast(r.message);await loadOrders(1);await loadDashboard();}catch(e){showToast(e.message);}}
  async function loadTrash(){const body=$("trashBody");body.innerHTML='<tr><td colspan="3" class="empty">Memuat...</td></tr>';try{const d=await apiFetch("/api/orders/trash");const rows=d.orders||[];if(!rows.length){body.innerHTML='<tr><td colspan="3" class="empty">Tempat Sampah kosong.</td></tr>';return;}body.innerHTML=rows.map(o=>'<tr><td><strong>'+escapeHtml(o.order_number)+'</strong></td><td>'+escapeHtml(formatOrderDate(o.order_date,o.created_at))+'</td><td>'+escapeHtml(o.platform||"-")+'</td><td>'+money(o.total_amount)+'</td><td>'+escapeHtml(o.deleted_at?new Date(o.deleted_at).toLocaleString("id-ID"):"-")+'</td><td><button class="action" data-restore-order="'+Number(o.id)+'">Pulihkan</button><button class="action delete" data-permanent-order="'+Number(o.id)+'">Hapus Permanen</button></td></tr>').join("");body.querySelectorAll("[data-restore-order]").forEach(b=>b.addEventListener("click",async()=>{if(!confirm("Pulihkan pesanan ini?"))return;try{const r=await apiFetch("/api/orders/"+Number(b.dataset.restoreOrder)+"/restore",{method:"POST",body:{}});showToast(r.message);loadTrash();loadDashboard();}catch(e){showToast(e.message);}}));body.querySelectorAll("[data-permanent-order]").forEach(b=>b.addEventListener("click",()=>openPermanentDelete(Number(b.dataset.permanentOrder))));}catch(e){body.innerHTML='<tr><td colspan="3" class="empty">'+escapeHtml(e.message)+'</td></tr>';}}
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

  $("refreshOrders").addEventListener("click",()=>loadOrders(ordersPage));
  function refreshOrderProductOptions(){
    $("orderProductOptions").innerHTML=products.map(p=>'<option value="'+escapeHtml(p.name)+'"></option>').join("");
  }
  function addOrderItemRow(removable=false){
    const div=document.createElement("div");div.className="order-item";
    div.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center"><label>Produk'+(removable?' tambahan':'')+'</label>'+(removable?'<button type="button" class="action delete remove-item">Hapus</button>':'')+'</div><label>Nama Produk</label><input class="order-product-name" list="orderProductOptions" required maxlength="150" placeholder="Pilih atau ketik nama produk"><label>Jumlah</label><input class="order-quantity" type="number" min="1" step="1" value="1" required><label>Total Harga Produk (Rp)</label><input class="order-total-price" type="number" min="0" step="1" required placeholder="Total untuk produk ini">';
    $("orderItems").appendChild(div);
    div.querySelector(".remove-item")?.addEventListener("click",()=>div.remove());
  }
  $("addOrderButton").addEventListener("click",async()=>{try{const data=await apiFetch("/api/products");products=data.products||[];$("orderForm").reset();$("orderItems").innerHTML="";refreshOrderProductOptions();addOrderItemRow(false);$("orderNotice").textContent="";$("orderModal").classList.remove("hidden");}catch(e){showToast(e.message);}});
  $("addOrderItem").addEventListener("click",()=>addOrderItemRow(true));
  function closeOrder(){$("orderModal").classList.add("hidden");}
  $("cancelOrder").addEventListener("click",closeOrder); $("orderModal").addEventListener("click",e=>{if(e.target===$("orderModal"))closeOrder();});
  $("orderForm").addEventListener("submit",async e=>{
    e.preventDefault();const btn=$("saveOrder");btn.disabled=true;$("orderNotice").textContent="";
    const items=[...document.querySelectorAll("#orderItems .order-item")].map(x=>{
      const name=x.querySelector(".order-product-name").value.trim();
      const product=products.find(p=>String(p.name||"").trim().toLowerCase()===name.toLowerCase());
      return {productId:product?Number(product.id):0,productName:name,quantity:Number(x.querySelector(".order-quantity").value),totalPrice:Number(x.querySelector(".order-total-price").value)};
    });
    try{const r=await apiFetch("/api/orders",{method:"POST",body:{orderNumber:$("orderNumber").value,platform:$("orderPlatform").value,paymentMethod:$("orderPaymentMethod").value,paymentStatus:$("orderPayment").value,items}});closeOrder();showToast(r.message);await loadOrders(1);await loadDashboard();await loadProducts();}
    catch(err){$("orderNotice").textContent=err.message;}finally{btn.disabled=false;}
  });

  function dateOnly(d){return \`\${d.getFullYear()}-\${String(d.getMonth()+1).padStart(2,"0")}-\${String(d.getDate()).padStart(2,"0")}\`;}
  function reportDates(){const raw=$("reportDate").value||dateOnly(new Date());const d=new Date(raw+"T12:00:00");let from,to;const period=$("reportPeriod").value;if(period==="monthly"){from=new Date(d.getFullYear(),d.getMonth(),1);to=new Date(d.getFullYear(),d.getMonth()+1,0);}else if(period==="weekly"){const day=(d.getDay()+6)%7;from=new Date(d);from.setDate(d.getDate()-day);to=new Date(from);to.setDate(from.getDate()+6);}else{from=new Date(d);to=new Date(d);}return {from:dateOnly(from),to:dateOnly(to)};}
  function updateReportRange(){if(!$('reportDate').value)$('reportDate').value=dateOnly(new Date());const r=reportDates();$('reportRange').textContent=\`Periode: \${r.from} sampai \${r.to}\`;}
  let generatedReportChat = "";
  function clearReportChatPreview(){generatedReportChat="";$("reportChatPreview").classList.add("hidden");$("copyReportChat").classList.add("hidden");}
  $("reportPeriod").addEventListener("change",()=>{updateReportRange();clearReportChatPreview();});
  $("reportDate").addEventListener("change",()=>{updateReportRange();clearReportChatPreview();});
  function reportChatPeriodWords(){const p=$("reportPeriod").value;return p==="weekly"?"Minggu Ini":p==="monthly"?"Bulan Ini":"Hari Ini";}
  function reportChatDateLabel(from,to){return from===to?from:(from+" s.d. "+to);}
  function buildReportChatText(metrics,range){
    return [
      "*REKAP "+reportPeriodLabel()+" CAPSTIFY*",
      "Tanggal: "+reportChatDateLabel(range.from,range.to),
      "",
      "1. Order Masuk: "+Number(metrics.createdOrders||0),
      "2. Barang Sudah Ada Resi: "+Number(metrics.receiptOrders||0),
      "3. Barang Diserahkan ke Logistik: "+Number(metrics.shippedOrders||0),
      "4. Barang Belum Diproses: "+Number(metrics.unprocessedOrders||0)
    ].join("\\n");
  }
  $("generateReportChat").addEventListener("click",async()=>{
    const button=$("generateReportChat"),range=reportDates();button.disabled=true;
    clearReportChatPreview();
    $("reportSummary").textContent="Membuat laporan chat...";
    try{
      const result=await apiFetch("/api/reports/chat?from="+encodeURIComponent(range.from)+"&to="+encodeURIComponent(range.to));
      generatedReportChat=buildReportChatText(result.metrics||{},range);
      $("reportChatPreview").textContent=generatedReportChat;
      $("reportChatPreview").classList.remove("hidden");
      $("copyReportChat").classList.remove("hidden");
      $("reportSummary").textContent="Laporan chat berhasil dibuat. Kamu bisa menyalinnya dan menambahkan keterangan sendiri.";
    }catch(error){$("reportSummary").textContent=error.message;showToast(error.message);}
    finally{button.disabled=false;}
  });
  $("copyReportChat").addEventListener("click",async()=>{
    if(!generatedReportChat)return;
    try{
      if(navigator.clipboard&&window.isSecureContext)await navigator.clipboard.writeText(generatedReportChat);
      else{const area=document.createElement("textarea");area.value=generatedReportChat;area.style.position="fixed";area.style.opacity="0";document.body.appendChild(area);area.select();const copied=document.execCommand("copy");area.remove();if(!copied)throw new Error("Browser tidak mengizinkan penyalinan otomatis.");}
      showToast("Laporan chat berhasil disalin.");
    }catch(error){showToast(error.message||"Gagal menyalin laporan chat.");}
  });
  function reportPeriodLabel(){const p=$("reportPeriod").value;return p==="weekly"?"MINGGUAN":p==="monthly"?"BULANAN":"HARIAN";}
  function reportTitle(){return "REKAP PENJUALAN "+reportPeriodLabel();}
  function reportStatusLabel(status){return ({new:"Belum Diproses",processing:"Sedang Diproses",packed:"Siap Dikirim",shipped:"Dalam Perjalanan",delivered:"Selesai",completed:"Selesai",cancelled:"Dibatalkan",partially_refunded:"Refund",refunded:"Refund"})[String(status||"new").toLowerCase()]||String(status||"—");}
  function reportTableRows(rows){return rows.map((x,i)=>{
    const adjustment=x.row_type==="adjustment";
    const label=adjustment?(x.adjustment_type==="cancelled"?"Pembatalan":"Refund"):[x.product_name||"—",x.variant||""].filter(Boolean).join(" - ");
    const status=adjustment?(x.adjustment_type==="cancelled"?"Dibatalkan":"Refund dicatat"):reportStatusLabel(x.order_status);
    return [i+1,formatOrderDate(x.order_date,x.created_at,true),x.order_number||"—",x.platform||"-",String(x.payment_method||"non_cod").toLowerCase()==="cod"?"COD":"Non-COD",label,adjustment?"":Number(x.quantity||0),adjustment?"":Number(x.subtotal||0),adjustment?Number(x.adjustment_amount||0):"",status];
  });}
  function reportDocumentRows(rows){return reportTableRows(rows);}
  function csvValue(value){let text=String(value??"");if("=+@-".includes(text[0])||text.charCodeAt(0)===9||text.charCodeAt(0)===13)text="'"+text;return '"'+text.replace(/"/g,'""')+'"';}

  
function excelEscape(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function excelCell(value) {
  const numeric = typeof value === "number" && Number.isFinite(value);
  return '<Cell><Data ss:Type="' +
  (numeric ? 'Number' : 'String') +
  '">' + excelEscape(value) + '</Data></Cell>';
}

function buildExcelReport(report, range) {
  const s = report.summary || {};

  const summaryRows = [
    ["REKAP PENJUALAN CAPSTIFY", reportPeriodLabel()],
    ["Periode", range.from + " s.d. " + range.to],
    ["Order Masuk", Number(s.orderCount || 0)],
    ["Sudah Ada Resi", Number(s.receiptOrders || 0)],
    ["Diserahkan ke Logistik", Number(s.shippedOrders || 0)],
    ["Belum Diproses", Number(s.unprocessedOrders || 0)],
    ["Total Barang Diserahkan", Number(s.shippedQuantity || 0)],
    ["Total Harga", Number(s.revenue || 0)],
    ["Refund", Number(s.refunds || 0)],
    ["Total Bersih", Number(s.netRevenue || 0)]
  ];

  const headers = [
    "No.",
    "Tanggal Order",
    "Tanggal Resi",
    "Tanggal Diserahkan ke Logistik",
    "No. Pesanan",
    "Platform",
    "Pembayaran",
    "Nama Produk",
    "Jumlah Barang",
    "Total Harga",
    "Refund & Pembatalan",
    "Total Final",
    "Status",
    "Nomor Resi"
  ];

  const details = (report.rows || []).map((x, i) => {
    const adjustment = x.row_type === "adjustment";
    const cancelled = x.adjustment_type === "cancelled";

    const product = adjustment
      ? (cancelled ? "Pembatalan" : "Refund")
      : [x.product_name || "", x.variant || ""].filter(Boolean).join(" - ");

    const amount = adjustment
      ? -Math.abs(Number(x.adjustment_amount || 0))
      : Number(x.subtotal || 0);

    const status = adjustment
      ? (cancelled ? "Dibatalkan" : "Refund dicatat")
      : reportStatusLabel(x.order_status);

    return [
      i + 1,
      formatOrderDate(x.order_date, x.created_at, true),
      x.tracking_received_at || "",
      x.shipped_at || "",
      x.order_number || "",
      x.platform || "",
      String(x.payment_method || "").toLowerCase() === "cod" ? "COD" : "Non-COD",
      product,
      adjustment ? 0 : Number(x.quantity || 0),
      adjustment ? 0 : Number(x.subtotal || 0),
      adjustment ? Math.abs(Number(x.adjustment_amount || 0)) : "",
      amount,
      status,
      x.tracking_number || ""
    ];
  });

  function worksheet(name, rows) {
  return '<Worksheet ss:Name="' + name + '"><Table>' +
    rows.map(row =>
      '<Row>' + row.map(excelCell).join('') + '</Row>'
    ).join('') +
    '</Table></Worksheet>';
}

  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<?mso-application progid="Excel.Sheet"?>' +
    '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" ' +
    'xmlns:o="urn:schemas-microsoft-com:office:office" ' +
    'xmlns:x="urn:schemas-microsoft-com:office:excel" ' +
    'xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">' +
    worksheet("Ringkasan", summaryRows) +

function buildExcelSheets(report, range) {
  const s = report.summary || {};

  const summary = [
    ["REKAP PENJUALAN CAPSTIFY"],
    ["Periode", range.from + " s.d. " + range.to],
    ["Order Masuk", Number(s.orderCount || 0)],
    ["Sudah Ada Resi", Number(s.receiptOrders || 0)],
    ["Diserahkan ke Logistik", Number(s.shippedOrders || 0)],
    ["Belum Diproses", Number(s.unprocessedOrders || 0)],
    ["Total Barang Diserahkan", Number(s.shippedQuantity || 0)],
    ["Total Harga", Number(s.revenue || 0)],
    ["Refund", Number(s.refunds || 0)],
    ["Total Bersih", Number(s.netRevenue || 0)]
  ];

  const details = [[
    "No.",
    "Tanggal Order",
    "Tanggal Resi",
    "Tanggal Diserahkan ke Logistik",
    "No. Pesanan",
    "Platform",
    "Pembayaran",
    "Nama Produk",
    "Jumlah Barang",
    "Total Harga",
    "Refund & Pembatalan",
    "Total Final",
    "Status",
    "Nomor Resi"
  ]];

  (report.rows || []).forEach(function(x, i) {
    const adj = x.row_type === "adjustment";
    const cancelled = x.adjustment_type === "cancelled";

    const product = adj
      ? (cancelled ? "Pembatalan" : "Refund")
      : [x.product_name || "", x.variant || ""]
          .filter(Boolean).join(" - ");

    details.push([
      i + 1,
      formatOrderDate(x.order_date, x.created_at, true),
      x.tracking_received_at || "",
      x.shipped_at || "",
      x.order_number || "",
      x.platform || "",
      String(x.payment_method || "").toLowerCase() === "cod"
        ? "COD" : "Non-COD",
      product,
      adj ? 0 : Number(x.quantity || 0),
      adj ? 0 : Number(x.subtotal || 0),
      adj ? Math.abs(Number(x.adjustment_amount || 0)) : "",
      adj ? -Math.abs(Number(x.adjustment_amount || 0))
          : Number(x.subtotal || 0),
      adj ? (cancelled ? "Dibatalkan" : "Refund dicatat")
          : reportStatusLabel(x.order_status),
      x.tracking_number || ""
    ]);
  });

  return {
    summary: summary,
    details: details
  };
}

$("saveReportDrive").addEventListener("click", async function() {
  const range = reportDates();
  const button = $("saveReportDrive");

  button.disabled = true;
  $("reportSummary").textContent = "Menyiapkan Excel...";

  try {
    const report = await apiFetch(
      "/api/reports?from=" +
      encodeURIComponent(range.from) +
      "&to=" +
      encodeURIComponent(range.to)
    );

    if (!report || report.success !== true) {
      throw new Error(report && report.message
        ? report.message : "Gagal mengambil data rekap.");
    }

    if (!window.XLSX) {
      await new Promise(function(resolve, reject) {
        const script = document.createElement("script");
        script.src = "https://cdn.jsdelivr.net/npm/xlsx@0.18.5/dist/xlsx.full.min.js";
        script.onload = resolve;
        script.onerror = function() {
          reject(new Error("Gagal memuat library Excel. Periksa koneksi internet."));
        };
        document.head.appendChild(script);
      });
    }

    const data = buildExcelSheets(report, range);
    const workbook = XLSX.utils.book_new();

    const sheetSummary = XLSX.utils.aoa_to_sheet(data.summary);
    const sheetDetails = XLSX.utils.aoa_to_sheet(data.details);

    sheetSummary["!cols"] = [
      { wch: 32 },
      { wch: 28 }
    ];

    sheetDetails["!cols"] = [
      { wch: 7 },
      { wch: 16 },
      { wch: 18 },
      { wch: 25 },
      { wch: 22 },
      { wch: 14 },
      { wch: 14 },
      { wch: 35 },
      { wch: 14 },
      { wch: 18 },
      { wch: 20 },
      { wch: 18 },
      { wch: 20 },
      { wch: 22 }
    ];

    XLSX.utils.book_append_sheet(workbook, sheetSummary, "Ringkasan");
    XLSX.utils.book_append_sheet(workbook, sheetDetails, "Detail Pesanan");

    XLSX.writeFile(
      workbook,
      "Rekap_Capstify_" + range.from + "_sd_" + range.to + ".xlsx"
    );

    $("reportSummary").textContent =
      "File Excel berhasil dibuat. Periksa folder Download.";

    showToast("Rekap Excel berhasil diunduh.");

  } catch (error) {
    $("reportSummary").textContent = error.message;
    showToast(error.message || "Gagal mengunduh Excel.");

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
