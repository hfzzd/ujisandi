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


class TestUmum(unittest.TestCase):
    def test_tanpa_perintah_kode_2(self):
        kode, keluar, _ = jalankan([])
        self.assertEqual(kode, 2)
        self.assertIn("usage", keluar)


if __name__ == "__main__":
    unittest.main()
