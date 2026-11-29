from pathlib import Path

path = Path("src/index.js")
s = path.read_text(encoding="utf-8")

def replace_once(old, new, label):
    global s
    count = s.count(old)
    if count != 1:
        raise SystemExit(f"Gagal: pola {label!r} ditemukan {count} kali (diharapkan 1). Tidak ada file yang ditulis.")
    s = s.replace(old, new, 1)

# 1. Exclude cancelled orders from report detail rows, matching the summary.
replace_once(
    "WHERE o.deleted_at IS NULL AND date(o.created_at, '+7 hours') BETWEEN ? AND ?",
    "WHERE o.deleted_at IS NULL AND LOWER(COALESCE(o.order_status,'')) != 'cancelled' AND date(o.created_at, '+7 hours') BETWEEN ? AND ?",
    "filter laporan pesanan batal"
)

# 2. Keep stock movement history immutable so historical stock calculations remain valid.
start = s.find('  if (method === "DELETE" && path === "/api/stock-movements") {')
end = s.find('\n  if (method === "POST" && path === "/api/stock-adjustments") {', start)
if start < 0 or end < 0:
    raise SystemExit("Gagal menemukan endpoint hapus riwayat stok. Tidak ada file yang ditulis.")
s = s[:start] + '''  if (method === "DELETE" && path === "/api/stock-movements") {
    return json({
      success: false,
      message: "Riwayat pergerakan stok tidak dapat dihapus karena menjadi dasar perhitungan stok historis. Buat penyesuaian stok sebagai koreksi."
    }, 409);
  }
''' + s[end:]

replace_once(
    '<div class="toolbar stock-toolbar"><button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button><label class="stock-select-all"><input id="selectAllStock" type="checkbox"> Pilih semua</label><span id="stockSelectionCount" class="muted">0 dipilih</span><button id="deleteSelectedStock" class="secondary" type="button" disabled>Hapus pilihan</button></div>',
    '<div class="toolbar stock-toolbar"><button id="refreshStock" class="secondary" type="button">↻ Muat ulang</button><span class="muted">Riwayat stok dikunci agar laporan historis tetap akurat. Koreksi melalui Stok Masuk/Keluar.</span></div>',
    "toolbar riwayat stok"
)
replace_once(
    '<tr><th>Pilih</th><th>Waktu</th><th>Kode</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr>',
    '<tr><th>Waktu</th><th>Kode</th><th>Produk</th><th>Jenis</th><th>Jumlah</th><th>Referensi</th><th>Catatan</th></tr>',
    "header tabel riwayat stok"
)
s = s.replace('<tr><td colspan="8" class="empty">Memuat riwayat...</td></tr>',
              '<tr><td colspan="7" class="empty">Memuat riwayat...</td></tr>')

sel_start = s.find('  let selectedStockIds = new Set();')
load_start = s.find('  async function loadStockMovements() {')
if sel_start >= 0 and load_start > sel_start:
    s = s[:sel_start] + s[load_start:]

load_start = s.find('  async function loadStockMovements() {')
refresh = s.find('  $("refreshStock").addEventListener("click", loadStockMovements);', load_start)
if load_start < 0 or refresh < 0:
    raise SystemExit("Gagal menemukan renderer riwayat stok. Tidak ada file yang ditulis.")

renderer = r'''  async function loadStockMovements() {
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
        return `<tr>
          <td>${escapeHtml(date)}</td>
          <td><strong>${escapeHtml(row.sku || "-")}</strong></td>
          <td>${escapeHtml(row.name || "-")} ${escapeHtml(row.variant || "")}</td>
          <td>${incoming ? "Masuk" : "Keluar"}</td>
          <td>${incoming ? "+" : "-"}${number(row.quantity)}</td>
          <td>${escapeHtml(row.reference || "-")}</td>
          <td>${escapeHtml(row.notes || "-")}</td>
        </tr>`;
      }).join("");
    } catch (error) {
      $("stockBody").innerHTML = '<tr><td colspan="7" class="empty">' + escapeHtml(error.message) + '</td></tr>';
    }
  }

'''
s = s[:load_start] + renderer + s[refresh:]
path.write_text(s, encoding="utf-8")
print("Perbaikan web diterapkan ke src/index.js")
