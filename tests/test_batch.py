"""Unit test mesin audit batch + ekspor aman.

Termasuk regresi audit malam 30 Des (poin a-f) dan audit pagi
31 Des (dedup beda kapital, label diawali #, wordlist kosong).
"""

import base64
import csv
import hashlib
import io
import json
import unittest

from ujisandi.batch import BarisBatch, HasilBatch, audit_batch, \
    parse_baris_batch
from ujisandi.ekspor import bersihkan_teks, ekspor_csv, ekspor_json

BCRYPT = ("$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJ"
          "ZdL17lhWy")


def md5(teks):
    return hashlib.md5(teks.encode()).hexdigest()


class TestParseBarisBatch(unittest.TestCase):
    def test_format_label_hash_komentar_kosong(self):
        baris = parse_baris_batch([
            "# komentar tanpa tab\n",
            "\n",
            "akun1\t" + md5("garuda") + "\n",
            md5("sayang") + "\r\n",
        ])
        self.assertEqual(len(baris), 2)
        self.assertEqual(baris[0].label, "akun1")
        self.assertEqual(baris[0].nomor, 3)
        self.assertEqual(baris[1].label, "")

    def test_label_diawali_pagar_tidak_hilang(self):
        # Regresi audit pagi 31 Des: "#akun1<TAB>hash" dulu hilang
        # diam-diam karena dianggap komentar.
        baris = parse_baris_batch([
            "#akun1\t" + md5("garuda") + "\n",
            "akun2\t" + md5("sayang") + "\n",
        ])
        self.assertEqual([b.label for b in baris], ["#akun1", "akun2"])

    def test_bom_baris_pertama_dibuang(self):
        baris = parse_baris_batch(["\ufeffakun1\t" + md5("garuda")])
        self.assertEqual(baris[0].label, "akun1")
        baris = parse_baris_batch(["\ufeff" + md5("garuda")])
        self.assertEqual(baris[0].hash_teks, md5("garuda"))


class TestAuditBatch(unittest.TestCase):
    def test_ketemu_dan_bcrypt_di_tengah_jadi_galat(self):
        # Poin (c): satu baris rusak tidak membatalkan batch.
        baris = parse_baris_batch([
            "satu\t" + md5("garuda"),
            "dua\t" + BCRYPT,
            "tiga\t" + md5("tidak-ada-di-wordlist-xyz"),
        ])
        hasil = audit_batch(baris, ["garuda"], pakai_mangling=False)
        self.assertEqual([b.status for b in baris],
                         ["ditemukan", "galat", "tidak-ditemukan"])
        self.assertIn("bcrypt", baris[1].pesan)
        self.assertEqual(hasil.jumlah_ditemukan, 1)
        self.assertEqual(hasil.jumlah_galat, 1)
        # Plaintext tidak masuk dict bawaan.
        self.assertNotIn("garuda", str(hasil.ke_dict()))
        self.assertEqual(
            hasil.ke_dict(tampilkan=True)["hasil"][0]["kata_sandi"],
            "garuda")

    def test_kata_duplikat_dan_hash_duplikat_sekali(self):
        # Poin (b): 100x kata sama tanpa mangling = 1 kandidat/hash;
        # hash identik diaudit sekali.
        baris = parse_baris_batch([
            md5("tidak-ada-xyz"), md5("tidak-ada-xyz"),
            md5("lainnya-xyz")])
        hasil = audit_batch(baris, ["sayang"] * 100,
                            pakai_mangling=False)
        self.assertEqual(hasil.jumlah_kata, 1)
        self.assertEqual(hasil.jumlah_pemeriksaan, 2)
        self.assertTrue(baris[1].duplikat)
        self.assertEqual(baris[1].status, baris[0].status)

    def test_hex_beda_kapital_diaudit_sekali(self):
        # Regresi audit pagi 31 Des: MD5 kecil vs BESAR dulu diaudit
        # dua kali (2 pemeriksaan, duplikat=False).
        target = md5("garuda")
        baris = parse_baris_batch([target, target.upper()])
        hasil = audit_batch(baris, ["garuda"], pakai_mangling=False)
        self.assertEqual(hasil.jumlah_pemeriksaan, 1)
        self.assertTrue(baris[1].duplikat)
        self.assertEqual(baris[1].status, "ditemukan")

    def test_mysql41_beda_kapital_diaudit_sekali(self):
        target = "*" + hashlib.sha1(
            hashlib.sha1(b"rahasia").digest()).hexdigest().upper()
        baris = parse_baris_batch([target, target.lower()])
        hasil = audit_batch(baris, ["rahasia"], pakai_mangling=False)
        self.assertEqual(hasil.jumlah_pemeriksaan, 1)
        self.assertTrue(baris[1].duplikat)

    def test_format_berlabel_peka_kapital_tidak_dedup(self):
        # Base64 PBKDF2 peka kapital: beda kapital = hash berbeda,
        # tidak boleh ikut dinormalisasi seperti hex.
        dk = hashlib.pbkdf2_hmac("sha256", b"bandung", b"garam", 1000)
        b64 = base64.b64encode(dk).decode()
        target = "pbkdf2_sha256$1000$garam$" + b64
        for i, ch in enumerate(b64):
            if ch.isalpha():
                b64_beda = b64[:i] + ch.swapcase() + b64[i + 1:]
                break
        baris = parse_baris_batch(
            [target, "pbkdf2_sha256$1000$garam$" + b64_beda])
        hasil = audit_batch(baris, ["bukan"], pakai_mangling=False)
        self.assertFalse(baris[1].duplikat)
        self.assertEqual(hasil.jumlah_pemeriksaan, 2)

    def test_maks_kandidat_total_seluruh_batch(self):
        # Poin (d): batas total, bukan per hash.
        baris = parse_baris_batch(
            [md5(f"tidak-ada-{i}") for i in range(3)])
        hasil = audit_batch(
            baris, [f"kata{i}" for i in range(10)],
            pakai_mangling=False, maks_kandidat=5)
        self.assertEqual(hasil.jumlah_pemeriksaan, 5)
        self.assertTrue(hasil.batas_tercapai)
        self.assertIn("batas", [b.status for b in baris])
        self.assertTrue(any(b.batas_tercapai for b in baris))

    def test_wordlist_kosong_ditolak(self):
        # Regresi audit pagi 31 Des: dulu "tidak-ditemukan" 0 kata.
        baris = parse_baris_batch([md5("garuda")])
        with self.assertRaises(ValueError):
            audit_batch(baris, [])
        with self.assertRaises(ValueError):
            audit_batch(baris, ["", ""])

    def test_daftar_kosong_ditolak(self):
        with self.assertRaises(ValueError):
            audit_batch([], ["garuda"])


class TestEksporAman(unittest.TestCase):
    def hasil_dengan_label(self, label, pesan=""):
        baris = BarisBatch(nomor=1, label=label, status="galat",
                           pesan=pesan)
        return HasilBatch(baris=[baris])

    def test_csv_escape_formula_injection(self):
        # Poin (e): semua awalan rumus, termasuk setelah whitespace.
        for label in ("=cmd", "+cmd", "-cmd", "@cmd", "|cmd", "%cmd",
                      "  =cmd", "\t=cmd"):
            teks = ekspor_csv(self.hasil_dengan_label(label))
            sel = list(csv.reader(io.StringIO(teks)))[1][1]
            self.assertTrue(sel.startswith("'"),
                            f"label {label!r} tidak di-escape: {sel!r}")
        # Pesan tak tepercaya juga di-escape.
        teks = ekspor_csv(self.hasil_dengan_label("akun", pesan="=cmd"))
        sel = list(csv.reader(io.StringIO(teks)))[1][8]
        self.assertTrue(sel.startswith("'="))

    def test_csv_quoting_koma_dan_kutip(self):
        teks = ekspor_csv(self.hasil_dengan_label('a,b"c'))
        sel = list(csv.reader(io.StringIO(teks)))[1][1]
        self.assertEqual(sel, 'a,b"c')
        self.assertIn('"a,b""c"', teks)

    def test_kontrol_dan_bidi_dibuang(self):
        label = "akun\u202e1\x1b[31m\ufeff\u2066"
        self.assertEqual(bersihkan_teks(label), "akun1[31m")
        data = json.loads(ekspor_json(self.hasil_dengan_label(label)))
        self.assertEqual(data["hasil"][0]["label"], "akun1[31m")
        teks_csv = ekspor_csv(self.hasil_dengan_label(label))
        self.assertNotIn("\u202e", teks_csv)
        self.assertNotIn("\x1b", teks_csv)

    def test_karakter_format_cf_dibuang(self):
        # Audit sore 31 Des: Cf tak terlihat lolos bersihkan_teks.
        for cp in (0x200B, 0x200E, 0x200F, 0x061C, 0x00AD):
            label = "akun" + chr(cp) + "1"
            self.assertEqual(bersihkan_teks(label), "akun1", hex(cp))
        # ZWNJ/ZWJ dipertahankan: pembentuk huruf sah Arab/Indic.
        for cp in (0x200C, 0x200D):
            label = "akun" + chr(cp) + "1"
            self.assertEqual(bersihkan_teks(label), label, hex(cp))
        # Label yang menyembunyikan awal rumus di balik ZWSP tetap
        # di-escape setelah karakternya dibuang.
        teks = ekspor_csv(self.hasil_dengan_label("\u200b=cmd"))
        sel = list(csv.reader(io.StringIO(teks)))[1][1]
        self.assertEqual(sel, "'=cmd")

    def test_ekspor_tidak_memuat_plaintext(self):
        # Poin (f): cukup aturan mangling, bukan kata sandinya.
        baris = parse_baris_batch(["akun1\t" + md5("Sayang123")])
        hasil = audit_batch(baris, ["sayang"])
        self.assertEqual(baris[0].status, "ditemukan")
        for teks in (ekspor_json(hasil), ekspor_csv(hasil)):
            self.assertNotIn("Sayang123", teks)
            self.assertIn("kapital-awal+akhiran-123", teks)


if __name__ == "__main__":
    unittest.main()


class TestRegresiAuditPagi1JanCsv(unittest.TestCase):
    """Audit pagi 1 Jan: label diawali ZWJ/ZWNJ lolos escape CSV."""

    def hasil_dengan_label(self, label):
        baris = BarisBatch(nomor=1, label=label, status="galat")
        return HasilBatch(baris=[baris])

    def test_label_zwj_zwnj_di_escape(self):
        for label in ("\u200d=cmd", "\u200c=cmd", " \u200d+cmd"):
            with self.subTest(label=repr(label)):
                teks = ekspor_csv(self.hasil_dengan_label(label))
                sel = list(csv.reader(io.StringIO(teks)))[1][1]
                self.assertTrue(sel.startswith("'"), repr(sel))
                self.assertTrue(sel.endswith("cmd"), repr(sel))
