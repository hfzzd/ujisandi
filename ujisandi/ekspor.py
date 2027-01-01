"""Ekspor laporan audit batch ke JSON/CSV yang aman dibagikan.

Label dan pesan di laporan berasal dari berkas daftar hash, jadi teks
tak tepercaya. Dua bahaya yang dijaga di sini:

- Formula injection di spreadsheet: sel yang diawali ``= + - @ | %``
  (termasuk setelah whitespace/tab) bisa dieksekusi sebagai rumus saat
  CSV dibuka di Excel/Sheets. Sel seperti itu diberi awalan apostrof
  sehingga dibaca sebagai teks biasa.
- Karakter kontrol (termasuk ESC untuk ANSI), karakter format
  tak terlihat (kategori Unicode Cf: zero-width space U+200B, tanda
  arah U+200E/U+200F/U+061C, soft hyphen U+00AD, bidi
  U+202A-202E/U+2066-2069, BOM U+FEFF) dibuang dari semua sel dan
  dari label/pesan JSON, supaya laporan tidak bisa menyembunyikan
  atau membalik tampilan teksnya. Pengecualian eksplisit: ZWNJ
  (U+200C) dan ZWJ (U+200D) dipertahankan karena keduanya pembentuk
  huruf yang sah dalam skrip Arab/Persia dan Indic (mis. nama orang)
  dan tidak membalik arah teks. Karena dipertahankan, pemeriksaan
  formula-injection di bawah wajib mengabaikan ZWJ/ZWNJ di awal sel
  (label "\\u200d=cmd" tetap harus di-escape seperti "=cmd").

Ekspor TIDAK PERNAH memuat plaintext kata sandi yang ditemukan, walau
keluaran terminal memakai --tampilkan; yang dicatat hanya aturan
manglingnya. Tidak ada opsi ekspor-plaintext.
"""

import csv
import io
import json
import unicodedata

PERINGATAN_ETIKA = (
    "Peringatan: hanya audit hash milikmu sendiri (atau yang kamu "
    "punya izin tertulis untuk mengujinya).")

_BIDI = frozenset(
    [chr(c) for c in range(0x202A, 0x202F)]
    + [chr(c) for c in range(0x2066, 0x206A)]
    + ["\ufeff"])
_AWAL_RUMUS = frozenset("=+-@|%")


# ZWNJ/ZWJ dipertahankan (lihat docstring modul); Cf lain dibuang.
_CF_DIIZINKAN = frozenset(["\u200c", "\u200d"])


def bersihkan_teks(teks):
    """Buang karakter kontrol, format tak terlihat, dan bidi."""
    if teks is None:
        return ""
    return "".join(
        ch for ch in str(teks)
        if ch in _CF_DIIZINKAN
        or (ch not in _BIDI
            and unicodedata.category(ch) not in ("Cc", "Cf")))


def _sel_csv(nilai):
    """Satu sel CSV: dibersihkan + di-escape anti formula-injection."""
    if nilai is None:
        return ""
    if isinstance(nilai, bool):
        return "ya" if nilai else "tidak"
    if not isinstance(nilai, str):
        return nilai
    bersih = bersihkan_teks(nilai)
    # Awal rumus bisa disembunyikan di balik whitespace dan/atau
    # ZWJ/ZWNJ yang dipertahankan bersihkan_teks, dalam urutan apa
    # pun; semuanya dilewati sebelum memeriksa karakter pertama.
    awal = bersih
    while awal and (awal[0].isspace() or awal[0] in _CF_DIIZINKAN):
        awal = awal[1:]
    if awal[:1] in _AWAL_RUMUS:
        return "'" + bersih
    return bersih


def data_laporan(hasil, tampilkan=False):
    """Dict laporan batch dengan label/pesan/catatan yang dibersihkan.

    ``tampilkan`` hanya untuk keluaran terminal (--tampilkan); jalur
    ekspor berkas selalu memanggil tanpa argumen ini, jadi plaintext
    tidak pernah masuk berkas laporan.
    """
    data = hasil.ke_dict(tampilkan=tampilkan)
    for baris in data["hasil"]:
        baris["label"] = bersihkan_teks(baris["label"])
        if baris["pesan"] is not None:
            baris["pesan"] = bersihkan_teks(baris["pesan"])
        baris["catatan"] = [bersihkan_teks(c) for c in baris["catatan"]]
    data["peringatan"] = PERINGATAN_ETIKA
    return data


def ekspor_json(hasil):
    """Laporan JSON (tanpa plaintext) sebagai teks."""
    return json.dumps(data_laporan(hasil), ensure_ascii=False,
                      indent=2) + "\n"


_KOLOM_CSV = (
    "nomor_baris", "label", "status", "algoritma", "aturan",
    "jumlah_kandidat_dicoba", "batas_kandidat_tercapai", "duplikat",
    "pesan", "catatan",
)


def ekspor_csv(hasil):
    """Laporan CSV (tanpa plaintext) sebagai teks, quoting modul csv."""
    keluaran = io.StringIO(newline="")
    penulis = csv.writer(keluaran, lineterminator="\n")
    penulis.writerow(_KOLOM_CSV)
    for baris in data_laporan(hasil)["hasil"]:
        penulis.writerow([
            _sel_csv("; ".join(baris["catatan"]))
            if kolom == "catatan" else _sel_csv(baris[kolom])
            for kolom in _KOLOM_CSV
        ])
    return keluaran.getvalue()
