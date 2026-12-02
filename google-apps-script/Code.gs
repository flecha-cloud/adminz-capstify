/**
 * Capstify-Admin Z — Google Drive backup worker.
 * Chunked/resumable: pekerjaan panjang dilanjutkan oleh trigger berikutnya.
 */
const CAPSTIFY_TABLES = ["products", "orders", "order_items", "shipments", "stock_movements", "activity_logs"];
const CAPSTIFY_CHUNK = 40;
const CAPSTIFY_CHUNKS_PER_RUN = 20;
const CAPSTIFY_FORMAT = "capstify-admin-z-backup-manifest";
const CAPSTIFY_VERSION = 1;
const CAPSTIFY_ROOT_FOLDER = "Capstify Backup";
const CAPSTIFY_STATE_KEY = "CAPSTIFY_ACTIVE_JOB";

function generateBackupToken() {
  const token = Utilities.getUuid().replace(/-/g, "") + Utilities.getUuid().replace(/-/g, "");
  Logger.log("BACKUP_API_TOKEN (jangan dibagikan): " + token);
}

function setupCapstifyTriggers() {
  const props = PropertiesService.getScriptProperties();
  if (!props.getProperty("WORKER_URL") || !props.getProperty("BACKUP_API_TOKEN")) {
    throw new Error("Isi WORKER_URL dan BACKUP_API_TOKEN di Project Settings > Script Properties terlebih dahulu.");
  }
  ScriptApp.getProjectTriggers().forEach(t => {
    if (["dailyCapstifyBackup", "processCapstifyQueue"].includes(t.getHandlerFunction())) ScriptApp.deleteTrigger(t);
  });
  ScriptApp.newTrigger("dailyCapstifyBackup").timeBased().everyDays(1).atHour(2).inTimezone("Asia/Jakarta").create();
  ScriptApp.newTrigger("processCapstifyQueue").timeBased().everyMinutes(1).create();
  Logger.log("Trigger aktif: backup harian sekitar pukul 02.00 WIB; antrean diperiksa setiap menit.");
}

function dailyCapstifyBackup() {
  workerPost_("/api/internal/backup/queue", {});
  processCapstifyQueue();
}

function processCapstifyQueue() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1000)) return;
  try {
    let state = readState_();
    if (!state) {
      const data = workerGet_("/api/internal/backup/jobs");
      const job = (data.jobs || [])[0];
      if (!job) return;
      state = startJob_(job);
      saveState_(state);
    }
    runState_(state);
  } finally {
    lock.releaseLock();
  }
}

function startJob_(job) {
  workerPost_("/api/internal/backup/job-update", { id: job.id, status: "processing" });
  if (job.action === "restore") {
    return {
      jobId: job.id, action: "restore", stage: "safety_export",
      restoreFileId: job.file_id, tableIndex: 0, offset: 0,
      counts: {}, chunks: {}, folderId: "", folderName: ""
    };
  }
  return {
    jobId: job.id, action: "backup", stage: "export",
    tableIndex: 0, offset: 0, counts: {}, chunks: {}, folderId: "", folderName: ""
  };
}

function runState_(state) {
  try {
    if (state.stage === "safety_export" || state.stage === "export") {
      if (!state.folderId) createSnapshotFolder_(state, state.stage === "safety_export");
      const done = exportChunks_(state);
      if (!done) { saveState_(state); return; }
      const manifest = createManifest_(state);
      if (state.stage === "safety_export") {
        workerPost_("/api/internal/backup/register", { fileId: manifest.getId(), fileName: manifest.getName() });
        prepareRestore_(state);
        saveState_(state);
        runState_(state);
        return;
      }
      workerPost_("/api/internal/backup/job-update", {
        id: state.jobId, status: "completed", fileId: manifest.getId(), fileName: manifest.getName()
      });
      clearState_();
      return;
    }

    if (state.stage === "restore_reset") {
      workerPost_("/api/internal/backup/restore-reset", { jobId: state.jobId });
      state.stage = "restore_import";
      state.tableIndex = 0;
      state.chunkIndex = 0;
      saveState_(state);
    }

    if (state.stage === "restore_import") {
      const done = importChunks_(state);
      if (!done) { saveState_(state); return; }
      workerPost_("/api/internal/backup/restore-finish", { jobId: state.jobId });
      clearState_();
      return;
    }
  } catch (err) {
    markJobFailed_(state.jobId, err);
    clearState_();
  }
}

function createSnapshotFolder_(state, isSafety) {
  const root = getOrCreateRootFolder_();
  const stamp = Utilities.formatDate(new Date(), "Asia/Jakarta", "yyyy-MM-dd_HH-mm-ss");
  const prefix = isSafety ? "Backup_Pengaman" : "Backup_Capstify";
  state.folderName = prefix + "_" + stamp;
  state.folderId = root.createFolder(state.folderName).getId();
  state.counts = {};
  state.chunks = {};
  state.tableIndex = 0;
  state.offset = 0;
}

function exportChunks_(state) {
  let processed = 0;
  const folder = DriveApp.getFolderById(state.folderId);
  while (state.tableIndex < CAPSTIFY_TABLES.length && processed < CAPSTIFY_CHUNKS_PER_RUN) {
    const table = CAPSTIFY_TABLES[state.tableIndex];
    const result = workerGet_("/api/internal/backup/export?table=" + encodeURIComponent(table) +
      "&offset=" + state.offset + "&limit=" + CAPSTIFY_CHUNK);
    const rows = result.rows || [];
    if (rows.length) {
      const fileName = chunkFileName_(table, state.offset);
      replaceJsonFile_(folder, fileName, rows);
      state.counts[table] = (state.counts[table] || 0) + rows.length;
      state.chunks[table] = (state.chunks[table] || 0) + 1;
      state.offset += rows.length;
      processed++;
    }
    if (rows.length < CAPSTIFY_CHUNK) {
      state.tableIndex++;
      state.offset = 0;
    }
  }
  return state.tableIndex >= CAPSTIFY_TABLES.length;
}

function createManifest_(state) {
  const manifest = {
    format: CAPSTIFY_FORMAT,
    version: CAPSTIFY_VERSION,
    app: "Capstify-Admin Z",
    createdAt: new Date().toISOString(),
    timezone: "Asia/Jakarta",
    folderId: state.folderId,
    folderName: state.folderName,
    chunkSize: CAPSTIFY_CHUNK,
    tables: {}
  };
  CAPSTIFY_TABLES.forEach(table => {
    manifest.tables[table] = {
      count: state.counts[table] || 0,
      chunks: state.chunks[table] || 0
    };
  });
  const folder = DriveApp.getFolderById(state.folderId);
  const name = state.folderName + "_MANIFEST.json";
  return folder.createFile(name, JSON.stringify(manifest), "application/json");
}

function prepareRestore_(state) {
  const file = DriveApp.getFileById(state.restoreFileId);
  const manifest = JSON.parse(file.getBlob().getDataAsString("UTF-8"));
  validateManifest_(manifest);
  state.manifestFolderId = manifest.folderId;
  state.manifestTables = manifest.tables;
  state.stage = "restore_reset";
}

function importChunks_(state) {
  const folder = DriveApp.getFolderById(state.manifestFolderId);
  let processed = 0;
  while (state.tableIndex < CAPSTIFY_TABLES.length && processed < CAPSTIFY_CHUNKS_PER_RUN) {
    const table = CAPSTIFY_TABLES[state.tableIndex];
    const info = state.manifestTables[table];
    const totalChunks = Number(info.chunks || 0);
    if (state.chunkIndex >= totalChunks) {
      state.tableIndex++;
      state.chunkIndex = 0;
      continue;
    }
    const offset = state.chunkIndex * CAPSTIFY_CHUNK;
    const fileName = chunkFileName_(table, offset);
    const files = folder.getFilesByName(fileName);
    if (!files.hasNext()) throw new Error("File bagian backup tidak ditemukan: " + fileName);
    const rows = JSON.parse(files.next().getBlob().getDataAsString("UTF-8"));
    if (!Array.isArray(rows) || rows.length > CAPSTIFY_CHUNK) throw new Error("Isi bagian backup tidak valid: " + fileName);
    workerPost_("/api/internal/backup/restore-import", { table: table, rows: rows });
    state.chunkIndex++;
    processed++;
  }
  return state.tableIndex >= CAPSTIFY_TABLES.length;
}

function validateManifest_(manifest) {
  if (!manifest || manifest.format !== CAPSTIFY_FORMAT || manifest.version !== CAPSTIFY_VERSION ||
      !manifest.folderId || !manifest.tables || Number(manifest.chunkSize) !== CAPSTIFY_CHUNK) {
    throw new Error("File manifest backup tidak dikenali atau versinya tidak cocok.");
  }
  CAPSTIFY_TABLES.forEach(table => {
    const item = manifest.tables[table];
    if (!item || !Number.isSafeInteger(Number(item.count)) || !Number.isSafeInteger(Number(item.chunks)) ||
        Number(item.count) < 0 || Number(item.chunks) < 0) {
      throw new Error("Informasi tabel " + table + " tidak lengkap dalam backup.");
    }
  });
}

function chunkFileName_(table, offset) {
  return table + "_" + Utilities.formatString("%08d", offset) + ".json";
}

function replaceJsonFile_(folder, name, value) {
  const old = folder.getFilesByName(name);
  while (old.hasNext()) old.next().setTrashed(true);
  folder.createFile(name, JSON.stringify(value), "application/json");
}

function getOrCreateRootFolder_() {
  const props = PropertiesService.getScriptProperties();
  const id = props.getProperty("BACKUP_ROOT_FOLDER_ID");
  if (id) {
    try { return DriveApp.getFolderById(id); } catch (err) { /* folder sudah tidak ada */ }
  }
  const folders = DriveApp.getFoldersByName(CAPSTIFY_ROOT_FOLDER);
  const folder = folders.hasNext() ? folders.next() : DriveApp.createFolder(CAPSTIFY_ROOT_FOLDER);
  props.setProperty("BACKUP_ROOT_FOLDER_ID", folder.getId());
  return folder;
}

function readState_() {
  const raw = PropertiesService.getScriptProperties().getProperty(CAPSTIFY_STATE_KEY);
  return raw ? JSON.parse(raw) : null;
}
function saveState_(state) {
  PropertiesService.getScriptProperties().setProperty(CAPSTIFY_STATE_KEY, JSON.stringify(state));
}
function clearState_() {
  PropertiesService.getScriptProperties().deleteProperty(CAPSTIFY_STATE_KEY);
}

function workerGet_(path) { return workerRequest_(path, "get", null); }
function workerPost_(path, payload) { return workerRequest_(path, "post", payload); }
function workerRequest_(path, method, payload) {
  const props = PropertiesService.getScriptProperties();
  const baseUrl = (props.getProperty("WORKER_URL") || "").replace(/\/+$/, "");
  const token = props.getProperty("BACKUP_API_TOKEN") || "";
  if (!baseUrl || !token) throw new Error("WORKER_URL atau BACKUP_API_TOKEN belum diatur.");
  const options = { method: method, muteHttpExceptions: true, headers: { "X-Capstify-Backup-Token": token } };
  if (payload !== null) {
    options.contentType = "application/json";
    options.payload = JSON.stringify(payload);
  }
  const response = UrlFetchApp.fetch(baseUrl + path, options);
  const code = response.getResponseCode();
  let data;
  try { data = JSON.parse(response.getContentText()); }
  catch (err) { throw new Error("Worker mengirim respons yang tidak terbaca (HTTP " + code + ")."); }
  if (code < 200 || code >= 300 || data.success === false) {
    throw new Error(data.message || "Permintaan ke Capstify gagal (HTTP " + code + ").");
  }
  return data;
}

function markJobFailed_(jobId, err) {
  const message = String(err && err.message ? err.message : err).slice(0, 1500);
  try { workerPost_("/api/internal/backup/job-update", { id: jobId, status: "failed", error: message }); }
  catch (updateErr) { console.error("Gagal memperbarui status job: " + updateErr); }
  console.error("Capstify backup job " + jobId + " gagal: " + message);
}

/**
 * Google Sheets report receiver. Configure REPORT_API_TOKEN in Script Properties
 * and the same value as REPORT_SCRIPT_TOKEN in Cloudflare Worker secrets.
 */
function generateReportApiToken() {
  const token = Utilities.getUuid().replace(/-/g, "") + Utilities.getUuid().replace(/-/g, "");
  PropertiesService.getScriptProperties().setProperty("REPORT_API_TOKEN", token);
  Logger.log("REPORT_SCRIPT_TOKEN (salin ke Cloudflare Worker secret, jangan dibagikan): " + token);
}

function doPost(e) {
  try {
    const payload = JSON.parse((e && e.postData && e.postData.contents) || "{}");
    const expected = PropertiesService.getScriptProperties().getProperty("REPORT_API_TOKEN") || "";
    if (!expected || !payload.token || payload.token !== expected) {
      return reportJson_({ success: false, message: "Token integrasi tidak valid." });
    }
    const period = String(payload.period || "");
    const from = String(payload.from || "");
    const to = String(payload.to || "");
    if (!["daily", "weekly", "monthly"].includes(period) || !/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to) || from > to) {
      return reportJson_({ success: false, message: "Periode laporan tidak valid." });
    }
    const rows = Array.isArray(payload.rows) ? payload.rows : [];
    const summary = payload.summary || {};
    const spreadsheet = getOrCreateReportSpreadsheet_();
    ensureReportTabs_(spreadsheet);
    upsertReportDetails_(spreadsheet, rows);
    upsertReportPeriod_(spreadsheet, period, from, to, summary, rows);
    SpreadsheetApp.flush();
    return reportJson_({ success: true, spreadsheetUrl: spreadsheet.getUrl(), message: "Laporan berhasil diperbarui di Google Drive." });
  } catch (err) {
    console.error(err);
    return reportJson_({ success: false, message: String(err && err.message ? err.message : err).slice(0, 500) });
  }
}

function reportJson_(value) {
  return ContentService.createTextOutput(JSON.stringify(value)).setMimeType(ContentService.MimeType.JSON);
}

function getOrCreateReportSpreadsheet_() {
  const props = PropertiesService.getScriptProperties();
  let id = props.getProperty("REPORT_SPREADSHEET_ID");
  if (id) {
    try { return SpreadsheetApp.openById(id); } catch (err) { props.deleteProperty("REPORT_SPREADSHEET_ID"); }
  }
  const spreadsheet = SpreadsheetApp.create("Capstify - Laporan Penjualan");
  props.setProperty("REPORT_SPREADSHEET_ID", spreadsheet.getId());
  const folderName = "Capstify Laporan";
  const folders = DriveApp.getFoldersByName(folderName);
  const folder = folders.hasNext() ? folders.next() : DriveApp.createFolder(folderName);
  DriveApp.getFileById(spreadsheet.getId()).moveTo(folder);
  const firstSheet = spreadsheet.getSheets()[0];
  firstSheet.setName("Detail Pesanan");
  return spreadsheet;
}

function ensureReportTabs_(spreadsheet) {
  const detailHeaders = ["Tanggal Order", "Nomor Pesanan", "Platform", "Pembayaran", "Produk / Keterangan", "Jumlah", "Total Harga", "Refund & Pembatalan", "Total Bersih", "Status", "Nomor Resi", "Tanggal Resi Didapat", "Tanggal Diserahkan ke Logistik", "Kunci Baris"];
  const tabs = [
    { name: "Detail Pesanan", headers: detailHeaders },
    { name: "Harian", headers: ["Tanggal", "Mulai", "Selesai", "Order Masuk", "Resi Didapat", "Diserahkan ke Logistik", "Belum Diproses", "Total Barang", "Total Harga", "Diperbarui", "Refund & Pembatalan", "Total Bersih"] },
    { name: "Mingguan", headers: ["Periode Minggu", "Mulai", "Selesai", "Order Masuk", "Resi Didapat", "Diserahkan ke Logistik", "Belum Diproses", "Total Barang", "Total Harga", "Diperbarui", "Refund & Pembatalan", "Total Bersih"] },
    { name: "Bulanan", headers: ["Periode Bulan", "Mulai", "Selesai", "Order Masuk", "Resi Didapat", "Diserahkan ke Logistik", "Belum Diproses", "Total Barang", "Total Harga", "Diperbarui", "Refund & Pembatalan", "Total Bersih"] }
  ];

  // Pastikan semua tab baru tersedia sebelum menghapus tab laporan lama.
  tabs.forEach(tab => {
    const sheet = spreadsheet.getSheetByName(tab.name) || spreadsheet.insertSheet(tab.name);
    if (tab.name === "Detail Pesanan") migrateDetailHeaders_(sheet, detailHeaders);
    else {
      sheet.getRange(1, 1, 1, tab.headers.length).setValues([tab.headers]);
      styleReportSheet_(sheet, tab.headers.length);
    }
  });

  ["Dashboard", "Refund & Pembatalan", "Rekap Produk", "Rekap Platform"].forEach(name => {
    const oldSheet = spreadsheet.getSheetByName(name);
    if (oldSheet && spreadsheet.getSheets().length > 1) spreadsheet.deleteSheet(oldSheet);
  });

  // Urutan tab sesuai permintaan: Detail, Harian, Mingguan, Bulanan.
  tabs.forEach((tab, index) => {
    const sheet = spreadsheet.getSheetByName(tab.name);
    spreadsheet.setActiveSheet(sheet);
    spreadsheet.moveActiveSheet(index + 1);
  });
  spreadsheet.setActiveSheet(spreadsheet.getSheetByName("Detail Pesanan"));
}

function migrateDetailHeaders_(sheet, headers) {
  const lastRow = sheet.getLastRow();
  const lastCol = sheet.getLastColumn();
  if (lastRow === 0) {
    sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
    styleReportSheet_(sheet, headers.length);
    return;
  }
  const oldHeaders = sheet.getRange(1, 1, 1, Math.max(lastCol, 1)).getValues()[0].map(String);
  const oldIndex = {};
  oldHeaders.forEach((name, i) => { if (name) oldIndex[name] = i; });
  const newRows = [];
  if (lastRow > 1) {
    const oldRows = sheet.getRange(2, 1, lastRow - 1, Math.max(lastCol, 1)).getValues();
    oldRows.forEach(row => {
      const pick = (names, fallback) => {
        for (const name of names) {
          if (oldIndex[name] != null) return row[oldIndex[name]];
        }
        return fallback == null ? "" : row[fallback];
      };
      newRows.push([
        pick(["Tanggal Order", "Tanggal"], 0),
        pick(["Nomor Pesanan"], 1),
        pick(["Platform"], 2),
        pick(["Pembayaran"], 3),
        pick(["Produk / Keterangan", "Produk"], 4),
        pick(["Jumlah"], 5),
        pick(["Total Harga", "Total Harga Produk"], 6),
        pick(["Refund & Pembatalan", "Refund / Pembatalan"], 7),
        pick(["Total Bersih", "Total"], 8),
        pick(["Status"], 9),
        pick(["Nomor Resi"], 10),
        pick(["Tanggal Resi Didapat"], null),
        pick(["Tanggal Diserahkan ke Logistik"], null),
        pick(["Kunci Baris"], 11)
      ]);
    });
  }
  sheet.clearContents();
  sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
  if (newRows.length) sheet.getRange(2, 1, newRows.length, headers.length).setValues(newRows);
  styleReportSheet_(sheet, headers.length);
  if (sheet.getMaxColumns() > headers.length) sheet.hideColumns(headers.length + 1, sheet.getMaxColumns() - headers.length);
  if (sheet.getLastRow() > 1) {
    sheet.hideColumns(headers.length);
    sheet.getRange(2, 7, sheet.getLastRow() - 1, 3).setNumberFormat('"Rp" #,##0;[Red]-"Rp" #,##0');
  }
}

function upsertReportDetails_(spreadsheet, rows) {
  const sheet = spreadsheet.getSheetByName("Detail Pesanan") || spreadsheet.insertSheet("Detail Pesanan");
  const headers = ["Tanggal Order", "Nomor Pesanan", "Platform", "Pembayaran", "Produk / Keterangan", "Jumlah", "Total Harga", "Refund & Pembatalan", "Total Bersih", "Status", "Nomor Resi", "Tanggal Resi Didapat", "Tanggal Diserahkan ke Logistik", "Kunci Baris"];
  migrateDetailHeaders_(sheet, headers);
  const existing = sheet.getLastRow() > 1 ? sheet.getRange(2, 1, sheet.getLastRow() - 1, headers.length).getValues() : [];
  const index = new Map();
  existing.forEach((row, i) => {
    const key = typeof row[13] === "string" && row[13].includes("|") ? row[13] : "";
    if (key) index.set(key, i + 2);
  });
  const append = [];
  rows.forEach(row => {
    const orderNumber = String(row.order_number || "");
    const isAdjustment = row.row_type === "adjustment";
    const eventType = String(row.adjustment_type || "");
    const key = isAdjustment
      ? ["ADJ", orderNumber, eventType, row.event_date || row.order_date || ""].join("|")
      : [orderNumber, row.item_id || row.product_id || "", row.product_name || ""].join("|");
    const productLabel = isAdjustment ? (eventType === "cancelled" ? "Pembatalan" : "Refund") : [row.product_name || "", row.variant || ""].filter(Boolean).join(" - ");
    const productTotal = isAdjustment ? 0 : Number(row.subtotal || 0);
    const adjustmentValue = isAdjustment ? -Math.abs(Number(row.adjustment_amount || 0)) : "";
    const total = productTotal + (isAdjustment ? Number(adjustmentValue) : 0);
    const status = isAdjustment ? (eventType === "cancelled" ? "Dibatalkan" : "Refund dicatat") : row.order_status || "";
    const values = [
      row.event_date || row.order_date || "", orderNumber, row.platform || "",
      String(row.payment_method || "non_cod").toLowerCase() === "cod" ? "COD" : "Non-COD",
      productLabel, Number(row.quantity || 0), productTotal, adjustmentValue, total,
      status, row.tracking_number || "", row.tracking_received_at || "", row.shipped_at || "", key
    ];
    const target = index.get(key);
    if (target) sheet.getRange(target, 1, 1, headers.length).setValues([values]);
    else append.push(values);
  });
  if (append.length) sheet.getRange(sheet.getLastRow() + 1, 1, append.length, headers.length).setValues(append);
  styleReportSheet_(sheet, headers.length);
  sheet.hideColumns(headers.length);
  if (sheet.getMaxColumns() > headers.length) sheet.hideColumns(headers.length + 1, sheet.getMaxColumns() - headers.length);
  if (sheet.getLastRow() > 1) sheet.getRange(2, 7, sheet.getLastRow() - 1, 3).setNumberFormat('"Rp" #,##0;[Red]-"Rp" #,##0');
}

function upsertReportPeriod_(spreadsheet, period, from, to, summary, rows) {
  const config = {
    daily: { name: "Harian", label: "Tanggal" },
    weekly: { name: "Mingguan", label: "Periode Minggu" },
    monthly: { name: "Bulanan", label: "Periode Bulan" }
  }[period];
  const sheet = spreadsheet.getSheetByName(config.name) || spreadsheet.insertSheet(config.name);
  const headers = [config.label, "Mulai", "Selesai", "Order Masuk", "Resi Didapat", "Diserahkan ke Logistik", "Belum Diproses", "Total Barang", "Total Harga", "Diperbarui", "Refund & Pembatalan", "Total Bersih"];
  sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
  const last = sheet.getLastRow();
  let targetRow = 0;
  if (last > 1) {
    const ranges = sheet.getRange(2, 2, last - 1, 2).getValues();
    for (let i = 0; i < ranges.length; i++) {
      if (String(ranges[i][0]) === from && String(ranges[i][1]) === to) { targetRow = i + 2; break; }
    }
  }
  const quantity = rows.reduce((sum, row) => sum + (row.row_type === "sale" && String(row.order_status || "").toLowerCase() !== "cancelled" ? Number(row.quantity || 0) : 0), 0);
  const displayPeriod = period === "daily" ? from : period === "weekly" ? (from + " - " + to) : from.slice(0, 7);
  const values = [
    displayPeriod, from, to,
    Number(summary.orderCount || 0),
    Number(summary.receiptOrders || 0),
    Number(summary.shippedOrders || 0),
    Number(summary.unprocessedOrders || 0),
    quantity,
    Number(summary.revenue || 0),
    new Date(),
    Number(summary.refunds || 0),
    Number(summary.netRevenue != null ? summary.netRevenue : (Number(summary.revenue || 0) - Number(summary.refunds || 0)))
  ];
  if (targetRow) sheet.getRange(targetRow, 1, 1, headers.length).setValues([values]);
  else sheet.getRange(last + 1, 1, 1, headers.length).setValues([values]);
  styleReportSheet_(sheet, headers.length);
  if (sheet.getLastRow() > 1) {
    sheet.getRange(2, 9, sheet.getLastRow() - 1, 1).setNumberFormat('"Rp" #,##0');
    sheet.getRange(2, 11, sheet.getLastRow() - 1, 2).setNumberFormat('"Rp" #,##0;[Red]-"Rp" #,##0');
  }
}

function styleReportSheet_(sheet, columnCount) {
  sheet.setFrozenRows(1);
  sheet.getRange(1, 1, 1, columnCount).setFontWeight("bold").setBackground("#302744").setFontColor("#FFFFFF");
  sheet.autoResizeColumns(1, columnCount);
  if (sheet.getLastRow() > 1) sheet.getRange(2, 1, sheet.getLastRow() - 1, columnCount).setVerticalAlignment("middle");
}
