"""Unit test antarmuka baris perintah (kode keluar 0/1/2)."""

import io
import json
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


class TestUmum(unittest.TestCase):
    def test_tanpa_perintah_kode_2(self):
        kode, keluar, _ = jalankan([])
        self.assertEqual(kode, 2)
        self.assertIn("usage", keluar)


if __name__ == "__main__":
    unittest.main()
