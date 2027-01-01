"""Unit test antarmuka baris perintah (kode keluar 0/1/2)."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ujisandi.cli import main

MD5 = "5d41402abc4b2a76b9719d911017c592"
FRASA = "buku jendela kopi langit sepeda hujan"


def jalankan(argv, stdin=""):
    keluar, galat = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin)), \
            redirect_stdout(keluar), redirect_stderr(galat):
        kode = main(argv)
    return kode, keluar.getvalue(), galat.getvalue()


class TestPerintahNilai(unittest.TestCase):
    def test_kuat_kode_0(self):
        kode, keluar, _ = jalankan(["nilai", "--stdin"], FRASA + "\n")
        self.assertEqual(kode, 0)
        self.assertIn("Skor:", keluar)
        self.assertNotIn(FRASA, keluar)

    def test_lemah_kode_1(self):
        kode, keluar, _ = jalankan(["nilai", "--stdin"], "sayang123\n")
        self.assertEqual(kode, 1)
        self.assertNotIn("sayang123", keluar)

    def test_kosong_kode_2(self):
        kode, _, galat = jalankan(["nilai", "--stdin"], "\n")
        self.assertEqual(kode, 2)
        self.assertIn("Galat", galat)

    def test_json_tidak_memuat_kata_sandi(self):
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--json"], FRASA + "\n")
        self.assertEqual(kode, 0)
        data = json.loads(keluar)
        self.assertGreaterEqual(data["skor"], 3)
        self.assertNotIn(FRASA, keluar)

    def test_info_pribadi_dari_cli(self):
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--info-pribadi", "bandung,1998"],
            "bandung1998\n")
        self.assertEqual(kode, 1)
        self.assertIn("info pribadi", keluar)

    def test_prompt_tersembunyi_bawaan(self):
        with mock.patch("ujisandi.cli.getpass.getpass",
                        return_value=FRASA) as prompt:
            kode, _, _ = jalankan(["nilai"])
        prompt.assert_called_once()
        self.assertEqual(kode, 0)


class TestPerintahKenaliHash(unittest.TestCase):
    def test_dikenali_kode_0(self):
        kode, keluar, _ = jalankan(["kenali-hash", MD5])
        self.assertEqual(kode, 0)
        self.assertIn("MD5", keluar)
        self.assertIn("NTLM", keluar)  # ambiguitas disebutkan

    def test_json_kode_0(self):
        kode, keluar, _ = jalankan(["kenali-hash", MD5, "--json"])
        self.assertEqual(kode, 0)
        data = json.loads(keluar)
        self.assertTrue(data["dikenali"])
        self.assertEqual(data["kandidat"][0]["nama"], "MD5")
        self.assertNotIn(MD5, keluar)

    def test_dari_stdin(self):
        kode, keluar, _ = jalankan(["kenali-hash", "-"], MD5 + "\n")
        self.assertEqual(kode, 0)
        self.assertIn("MD5", keluar)

    def test_tidak_dikenali_kode_2(self):
        kode, _, galat = jalankan(["kenali-hash", "bukan-hash"])
        self.assertEqual(kode, 2)
        self.assertIn("Galat", galat)

    def test_ansi_tidak_digaungkan(self):
        jahat = "\x1b[31mmerah\x1b[0m"
        kode, keluar, galat = jalankan(["kenali-hash", jahat])
        self.assertEqual(kode, 2)
        self.assertNotIn("\x1b", keluar + galat)
        self.assertNotIn("merah", keluar + galat)


def md5(teks):
    return hashlib.md5(teks.encode()).hexdigest()


class TestPerintahAuditHash(unittest.TestCase):
    def buat_wordlist(self, isi):
        if isinstance(isi, str):
            isi = isi.encode()
        berkas = tempfile.NamedTemporaryFile(
            "wb", suffix=".txt", delete=False)
        berkas.write(isi)
        berkas.close()
        self.addCleanup(os.unlink, berkas.name)
        return berkas.name

    def test_ketemu_via_wordlist_kode_1_tanpa_plaintext(self):
        wl = self.buat_wordlist("cinta\nsayang\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("Sayang123"), "--wordlist", wl])
        self.assertEqual(kode, 1)
        self.assertIn("DITEMUKAN", keluar)
        self.assertIn("kapital-awal+akhiran-123", keluar)
        self.assertNotIn("Sayang123", keluar)
        self.assertIn("hanya audit hash milikmu sendiri", keluar)

    def test_tampilkan_menampilkan_plaintext(self):
        wl = self.buat_wordlist("sayang\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("Sayang123"), "--wordlist", wl,
             "--tampilkan"])
        self.assertEqual(kode, 1)
        self.assertIn("Sayang123", keluar)

    def test_tidak_ketemu_kode_0(self):
        wl = self.buat_wordlist("sayang\nbandung\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("frasa-acak-yang-tidak-ada"),
             "--wordlist", wl])
        self.assertEqual(kode, 0)
        self.assertIn("tidak ditemukan", keluar)
        self.assertIn("Kata dasar diperiksa: 2", keluar)

    def test_json_valid_tanpa_plaintext(self):
        wl = self.buat_wordlist("sayang\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("Sayang123"), "--wordlist", wl, "--json"])
        self.assertEqual(kode, 1)
        data = json.loads(keluar)
        self.assertTrue(data["ditemukan"])
        self.assertEqual(data["algoritma"], "MD5")
        self.assertNotIn("kata_sandi", data)
        self.assertNotIn("Sayang123", keluar)

    def test_wordlist_tidak_ada_kode_2(self):
        kode, _, galat = jalankan(
            ["audit-hash", md5("sayang"), "--wordlist",
             "/tidak/ada/wordlist-ini.txt"])
        self.assertEqual(kode, 2)
        self.assertIn("tidak ditemukan", galat)
        self.assertNotIn("Traceback", galat)

    def test_bcrypt_kode_2_dengan_penjelasan(self):
        bcrypt = ("$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJ"
                  "ZdL17lhWy")
        kode, _, galat = jalankan(["audit-hash", bcrypt])
        self.assertEqual(kode, 2)
        self.assertIn("bcrypt", galat)
        self.assertIn("pustaka standar", galat)

    def test_kamus_bawaan_tanpa_wordlist(self):
        kode, keluar, _ = jalankan(["audit-hash", md5("password1")])
        self.assertEqual(kode, 1)
        self.assertIn("DITEMUKAN", keluar)
        self.assertNotIn("password1", keluar)

    def test_frasa_spasi_dan_crlf_dan_baris_kosong(self):
        wl = self.buat_wordlist(b"\r\nfrasa rahasia saya\r\n\r\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("frasa rahasia saya"), "--wordlist", wl,
             "--tanpa-mangling"])
        self.assertEqual(kode, 1)
        self.assertIn("Kata dasar diperiksa: 1", keluar)

    def test_encoding_rusak_kode_2_tanpa_traceback(self):
        wl = self.buat_wordlist(b"sayang\n\xff\xfe bukan utf8\n")
        kode, _, galat = jalankan(
            ["audit-hash", md5("tidak-akan-ketemu"), "--wordlist", wl])
        self.assertEqual(kode, 2)
        self.assertIn("UTF-8", galat)
        self.assertNotIn("Traceback", galat)

    def test_tahun_kustom_dan_format_salah(self):
        wl = self.buat_wordlist("sayang\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("Sayang1998"), "--wordlist", wl,
             "--tahun", "1998-1998"])
        self.assertEqual(kode, 1)
        self.assertIn("akhiran-1998", keluar)
        kode, _, galat = jalankan(
            ["audit-hash", md5("Sayang1998"), "--wordlist", wl,
             "--tahun", "1998"])
        self.assertEqual(kode, 2)
        self.assertIn("--tahun", galat)

    def test_hash_dari_stdin_dan_tanpa_mangling(self):
        wl = self.buat_wordlist("sayang\n")
        kode, _, _ = jalankan(
            ["audit-hash", "-", "--wordlist", wl, "--tanpa-mangling"],
            md5("Sayang123") + "\n")
        self.assertEqual(kode, 0)

    def test_maks_kandidat_nol_kode_2(self):
        kode, _, galat = jalankan(
            ["audit-hash", md5("sayang"), "--maks-kandidat", "0"])
        self.assertEqual(kode, 2)
        self.assertIn("--maks-kandidat", galat)


class TestBerkasContoh(unittest.TestCase):
    """Label di contoh/hash-audit-contoh.txt harus tetap benar.

    Berkas contoh adalah janji ke pembaca README: dua hash pertama
    memang ketemu dari wordlist contoh (aturan manglingnya disebut),
    hash ketiga memang tidak. Test ini mengunci janji itu supaya
    perubahan mangling/audit tidak diam-diam membuat contohnya bohong.
    """

    AKAR = os.path.join(os.path.dirname(__file__), "..")
    WORDLIST = os.path.join(AKAR, "contoh", "wordlist-contoh.txt")

    def hash_contoh(self):
        jalur = os.path.join(self.AKAR, "contoh", "hash-audit-contoh.txt")
        with open(jalur, encoding="utf-8") as berkas:
            return [baris.strip() for baris in berkas
                    if baris.strip() and not baris.startswith("#")]

    def test_tiga_hash_contoh_sesuai_label(self):
        hash_md5, hash_pbkdf2, hash_frasa = self.hash_contoh()

        kode, keluar, _ = jalankan(
            ["audit-hash", hash_md5, "--wordlist", self.WORDLIST])
        self.assertEqual(kode, 1)
        self.assertIn("kapital-awal+akhiran-123", keluar)

        kode, keluar, _ = jalankan(
            ["audit-hash", hash_pbkdf2, "--wordlist", self.WORDLIST])
        self.assertEqual(kode, 1)
        self.assertIn("Aturan mangling: leet", keluar)

        kode, keluar, _ = jalankan(
            ["audit-hash", hash_frasa, "--wordlist", self.WORDLIST])
        self.assertEqual(kode, 0)
        self.assertIn("tidak ditemukan", keluar)

    def test_wordlist_contoh_24_kata_tanpa_komentar(self):
        # Wordlist dibaca apa adanya per baris, jadi berkas contoh
        # tidak boleh berisi baris komentar/kosong yang ikut dicoba.
        with open(self.WORDLIST, encoding="utf-8") as berkas:
            kata = [baris.rstrip("\n") for baris in berkas]
        self.assertEqual(len(kata), 24)
        self.assertTrue(all(kata))
        self.assertFalse(any(k.startswith("#") for k in kata))


class BuatBerkasMixin:
    def buat_berkas(self, isi, suffix=".txt"):
        if isinstance(isi, str):
            isi = isi.encode()
        berkas = tempfile.NamedTemporaryFile(
            "wb", suffix=suffix, delete=False)
        berkas.write(isi)
        berkas.close()
        self.addCleanup(os.unlink, berkas.name)
        return berkas.name


class TestPerintahAuditBatch(BuatBerkasMixin, unittest.TestCase):
    BCRYPT = ("$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJ"
              "ZdL17lhWy")

    def test_bom_wordlist_dan_berkas_batch_ketemu(self):
        # Regresi audit malam 30 Des poin (a) + label diawali #.
        wl = self.buat_berkas(b"\xef\xbb\xbfgaruda\n")
        bf = self.buat_berkas(
            "\ufeff#akun1\t" + md5("garuda") + "\n")
        kode, keluar, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling"])
        self.assertEqual(kode, 1)
        self.assertIn("#akun1", keluar)
        self.assertIn("ditemukan", keluar)
        self.assertNotIn("garuda\n", keluar.replace("#akun1", ""))

    def test_bom_wordlist_audit_hash_ketemu(self):
        wl = self.buat_berkas(b"\xef\xbb\xbfgaruda\n")
        kode, keluar, _ = jalankan(
            ["audit-hash", md5("garuda"), "--wordlist", wl,
             "--tanpa-mangling"])
        self.assertEqual(kode, 1)
        self.assertIn("DITEMUKAN", keluar)

    def test_wordlist_kosong_kode_2_batch_dan_hash(self):
        # Regresi audit pagi 31 Des: wordlist kosong menyesatkan.
        wl = self.buat_berkas("\n\n")
        bf = self.buat_berkas(md5("garuda") + "\n")
        for argv in (["audit-batch", bf, "--wordlist", wl],
                     ["audit-hash", md5("garuda"), "--wordlist", wl]):
            kode, _, galat = jalankan(argv)
            self.assertEqual(kode, 2, argv)
            self.assertIn("wordlist kosong", galat)
            self.assertNotIn("Traceback", galat)

    def test_berkas_batch_rusak_kode_2_tanpa_traceback(self):
        wl = self.buat_berkas("garuda\n")
        for bf in ("/tidak/ada/batch-ini.txt",
                   tempfile.gettempdir(),
                   self.buat_berkas(b"\xff\xfe bukan utf8\n"),
                   self.buat_berkas("# hanya komentar\n\n")):
            kode, _, galat = jalankan(
                ["audit-batch", bf, "--wordlist", wl])
            self.assertEqual(kode, 2, bf)
            self.assertIn("Galat", galat)
            self.assertNotIn("Traceback", galat)

    def test_bcrypt_di_tengah_kode_keluar(self):
        # Poin (c): ada temuan=1, bersih sebagian galat=0,
        # semua galat=2.
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(
            "satu\t" + md5("garuda") + "\n"
            "dua\t" + self.BCRYPT + "\n")
        kode, keluar, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling"])
        self.assertEqual(kode, 1)
        self.assertIn("galat", keluar)

        bf = self.buat_berkas(
            "satu\t" + md5("tidak-ada-xyz") + "\n"
            "dua\t" + self.BCRYPT + "\n")
        kode, keluar, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling"])
        self.assertEqual(kode, 0)
        self.assertIn("Galat: 1", keluar)

        bf = self.buat_berkas(
            "satu\t" + self.BCRYPT + "\n"
            "dua\tbukan-hash\n")
        kode, _, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling"])
        self.assertEqual(kode, 2)

    def test_maks_kandidat_total_dan_status_batas(self):
        # Poin (d) lewat CLI + JSON.
        wl = self.buat_berkas(
            "".join(f"kata{i}\n" for i in range(10)))
        bf = self.buat_berkas(
            "".join(md5(f"tidak-ada-{i}") + "\n" for i in range(3)))
        kode, keluar, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling",
             "--maks-kandidat", "5", "--json"])
        self.assertEqual(kode, 0)
        data = json.loads(keluar)
        self.assertEqual(data["jumlah_pemeriksaan"], 5)
        self.assertEqual(data["maks_kandidat_total"], 5)
        self.assertTrue(data["batas_kandidat_tercapai"])
        self.assertIn("batas", [h["status"] for h in data["hasil"]])

    def test_ekspor_tanpa_plaintext_walau_tampilkan(self):
        # Poin (f): --tampilkan hanya untuk terminal.
        wl = self.buat_berkas("sayang\n")
        bf = self.buat_berkas("akun1\t" + md5("Sayang123") + "\n")
        ej = self.buat_berkas("", suffix=".json")
        ec = self.buat_berkas("", suffix=".csv")
        kode, keluar, _ = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tampilkan",
             "--ekspor-json", ej, "--ekspor-csv", ec])
        self.assertEqual(kode, 1)
        self.assertIn("Sayang123", keluar)  # terminal boleh
        for jalur in (ej, ec):
            with open(jalur, encoding="utf-8") as berkas:
                isi = berkas.read()
            self.assertNotIn("Sayang123", isi)
            self.assertIn("kapital-awal+akhiran-123", isi)
        with open(ej, encoding="utf-8") as berkas:
            self.assertEqual(json.load(berkas)["jumlah_ditemukan"], 1)

    def test_label_ansi_disanitasi_di_terminal(self):
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(
            "\x1b[31mjahat\u202e\t" + md5("garuda") + "\n")
        kode, keluar, galat = jalankan(
            ["audit-batch", bf, "--wordlist", wl, "--tanpa-mangling"])
        self.assertEqual(kode, 1)
        self.assertNotIn("\x1b", keluar + galat)
        self.assertNotIn("\u202e", keluar + galat)

    def test_ekspor_ke_direktori_kode_2(self):
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(md5("garuda") + "\n")
        kode, _, galat = jalankan(
            ["audit-batch", bf, "--wordlist", wl,
             "--ekspor-json", tempfile.gettempdir()])
        self.assertEqual(kode, 2)
        self.assertIn("direktori", galat)
        self.assertNotIn("Traceback", galat)

    def test_ekspor_induk_tidak_ada_kode_2_sebelum_audit(self):
        # Audit sore 31 Des poin (b): jalur ekspor divalidasi
        # sebelum audit, jadi tidak ada hasil mahal yang hilang.
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(md5("garuda") + "\n")
        tujuan = os.path.join(tempfile.gettempdir(),
                              "ujisandi-tidak-ada-xyz", "laporan.json")
        kode, keluar, galat = jalankan(
            ["audit-batch", bf, "--wordlist", wl,
             "--ekspor-json", tujuan])
        self.assertEqual(kode, 2)
        self.assertIn("induk", galat)
        self.assertEqual(keluar, "")
        self.assertNotIn("Traceback", galat)

    def test_ekspor_json_csv_berkas_sama_kode_2(self):
        # Audit sore 31 Des poin (c): CSV tidak boleh diam-diam
        # menimpa JSON di berkas yang sama.
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(md5("garuda") + "\n")
        sama = self.buat_berkas("isi lama\n")
        kode, _, galat = jalankan(
            ["audit-batch", bf, "--wordlist", wl,
             "--ekspor-json", sama, "--ekspor-csv", sama])
        self.assertEqual(kode, 2)
        self.assertIn("sama", galat)
        with open(sama, encoding="utf-8") as berkas:
            self.assertEqual(berkas.read(), "isi lama\n")

    def test_ekspor_menunjuk_masukan_kode_2_tidak_tertimpa(self):
        # Poin (c): ekspor ke wordlist/berkas daftar hash (termasuk
        # lewat symlink) ditolak dan masukannya tetap utuh.
        wl = self.buat_berkas("garuda\n")
        bf = self.buat_berkas(md5("garuda") + "\n")
        for tujuan, isi_asli in ((wl, "garuda\n"),
                                 (bf, md5("garuda") + "\n")):
            kode, _, galat = jalankan(
                ["audit-batch", bf, "--wordlist", wl,
                 "--ekspor-csv", tujuan])
            self.assertEqual(kode, 2, tujuan)
            self.assertIn("masukan", galat)
            with open(tujuan, encoding="utf-8") as berkas:
                self.assertEqual(berkas.read(), isi_asli)
        tautan = wl + ".tautan"
        try:
            os.symlink(wl, tautan)
        except (OSError, NotImplementedError):
            self.skipTest("symlink tidak tersedia")
        self.addCleanup(os.unlink, tautan)
        kode, _, galat = jalankan(
            ["audit-batch", bf, "--wordlist", wl,
             "--ekspor-csv", tautan])
        self.assertEqual(kode, 2)
        self.assertIn("masukan", galat)
        with open(wl, encoding="utf-8") as berkas:
            self.assertEqual(berkas.read(), "garuda\n")


class TestNilaiProfil(unittest.TestCase):
    def test_profil_gagal_kode_1_walau_skor_cukup(self):
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--profil", "nist-800-63b"],
            "kuda-lari-pagi\n")  # 14 karakter, skor 3
        self.assertEqual(kode, 1)
        self.assertIn("TIDAK LOLOS", keluar)
        self.assertIn("bukan klaim", keluar)
        self.assertNotIn("kuda-lari-pagi", keluar)

    def test_profil_lolos_kode_0(self):
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--profil", "nist-800-63b"],
            "kuda-lari-pagi!\n")  # 15 karakter
        self.assertEqual(kode, 0)
        self.assertIn("Profil kebijakan", keluar)
        self.assertIn(": LOLOS", keluar)

    def test_dengan_mfa_melonggarkan_panjang(self):
        kode, _, _ = jalankan(
            ["nilai", "--stdin", "--profil", "nist-800-63b"],
            "pendek12345\n")
        self.assertEqual(kode, 1)
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--profil", "nist-800-63b",
             "--dengan-mfa"], "pendek12345\n")
        self.assertEqual(kode, 0)
        self.assertIn(": LOLOS", keluar)

    def test_konteks_dan_json_tanpa_kata_sandi(self):
        kode, keluar, _ = jalankan(
            ["nilai", "--stdin", "--profil", "nist-800-63b",
             "--konteks", "layanancontohku", "--json"],
            "layanancontohku\n")
        self.assertEqual(kode, 1)
        data = json.loads(keluar)
        self.assertFalse(data["profil_kebijakan"]["lolos"])
        self.assertIn("catatan_sistem", data["profil_kebijakan"])
        self.assertNotIn("layanancontohku", keluar)

    def test_opsi_profil_tanpa_profil_kode_2(self):
        kode, _, galat = jalankan(
            ["nilai", "--stdin", "--dengan-mfa"], "kuda1234\n")
        self.assertEqual(kode, 2)
        self.assertIn("--profil", galat)



class TestUmum(unittest.TestCase):
    def test_tanpa_perintah_kode_2(self):
        kode, keluar, _ = jalankan([])
        self.assertEqual(kode, 2)
        self.assertIn("usage", keluar)


if __name__ == "__main__":
    unittest.main()
