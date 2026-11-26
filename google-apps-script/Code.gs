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
