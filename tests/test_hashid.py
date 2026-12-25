"""Unit test pengenalan format hash."""

import unittest

from ujisandi.hashid import kenali_hash

# Contoh hash sungguhan dari kata "hello" (hashlib/crypt) dan format
# berawalan khas dengan parameter realistis.
MD5 = "5d41402abc4b2a76b9719d911017c592"
SHA1 = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
SHA224 = "ea09ae9cc6768c50fcee903ed054556e5bfc8347907f12598aa24193"
SHA256 = ("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938"
          "b9824")
SHA384 = ("59e1748777448c69de6b800d7a33bbfb9ff1b463e44354c3553bcdb9c6"
          "66fa90125a3c79f90397bdf5f6a13de828684f")
SHA512 = ("9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519"
          "673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46"
          "f73bcdec043")
BCRYPT = "$2b$12$" + "A" * 22 + "B" * 31
SHA512CRYPT = ("$6$rounds=5000$saltstring$FAGYDyoYriJZZozrqxKlj3e8sB/"
               "i7oiBKr0IsSILeeFjOstTzTN7VBrJXtFNTHuRzUnhy.z43X6Jd3KbH"
               "Z.me/")
SHA256CRYPT = "$5$saltstring$4mLzDd7PmpYGnmV6HHYAR6tJydOUyhkrRSQDy8q2eK8"
MD5CRYPT = "$1$salt$BSpYmSAZQYBttsZ28Ph1f/"
ARGON2ID = ("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$"
            "RdescudvJCsgt3ub+b+dWRWJTmaaJObG")
ARGON2I = ("$argon2i$v=19$m=4096,t=3,p=1$c29tZXNhbHQ$"
           "RdescudvJCsgt3ub+b+dWRWJTmaaJObG")
PBKDF2_DJANGO = ("pbkdf2_sha256$600000$salt1234$"
                 "uv3XYOJRZ8nhvIi1nirFPRQ3At+BYnanaCPgxDJPBX4=")
MYSQL41 = "*6B4F89A54E2D27ECD7E8DA05B4AB8FD9D1D8B119"
SCRYPT_PHC = "$scrypt$ln=14,r=8,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub"
SCRYPT_WERKZEUG = "scrypt:32768:8:1$salt1234$" + "ab" * 32


def nama_kandidat(hasil):
    return [k.nama for k in hasil.kandidat]


class TestHex(unittest.TestCase):
    def test_panjang_hex_dikenali(self):
        kasus = (
            (MD5, "MD5"), (SHA1, "SHA-1"), (SHA224, "SHA-224"),
            (SHA256, "SHA-256"), (SHA384, "SHA-384"), (SHA512, "SHA-512"),
        )
        for teks, nama in kasus:
            with self.subTest(nama=nama):
                hasil = kenali_hash(teks)
                self.assertEqual(hasil.utama.nama, nama)
                # Hex polos tidak berlabel: keyakinan tidak pernah tinggi
                # dan ambiguitasnya selalu disebutkan.
                self.assertEqual(hasil.utama.keyakinan, "sedang")
                self.assertGreater(len(hasil.kandidat), 1)

    def test_32_hex_ambigu_md5_ntlm(self):
        nama = nama_kandidat(kenali_hash(MD5))
        self.assertIn("MD5", nama)
        self.assertIn("NTLM", nama)

    def test_64_hex_ambigu_sha256_sha3(self):
        nama = nama_kandidat(kenali_hash(SHA256))
        self.assertIn("SHA-256", nama)
        self.assertIn("SHA3-256", nama)

    def test_hex_huruf_besar_dikenali(self):
        hasil = kenali_hash(MD5.upper())
        self.assertEqual(hasil.utama.nama, "MD5")
        self.assertTrue(any("huruf besar" in c for c in hasil.catatan))

    def test_mysql41(self):
        hasil = kenali_hash(MYSQL41)
        self.assertEqual(hasil.utama.nama, "MySQL41")
        self.assertEqual(hasil.utama.keyakinan, "tinggi")


class TestFormatBerawalan(unittest.TestCase):
    def test_bcrypt_semua_varian(self):
        for varian in ("2a", "2b", "2y"):
            with self.subTest(varian=varian):
                hasil = kenali_hash("$" + varian + BCRYPT[3:])
                self.assertIn("bcrypt", hasil.utama.nama)
                self.assertEqual(hasil.utama.keyakinan, "tinggi")

    def test_bcrypt_biaya_rendah_diperingatkan(self):
        hasil = kenali_hash("$2b$04$" + "A" * 53)
        self.assertTrue(any("rendah" in c for c in hasil.catatan))

    def test_crypt_keluarga(self):
        kasus = (
            (SHA512CRYPT, "sha512crypt"),
            (SHA256CRYPT, "sha256crypt"),
            (MD5CRYPT, "md5crypt"),
        )
        for teks, nama in kasus:
            with self.subTest(nama=nama):
                self.assertIn(nama, kenali_hash(teks).utama.nama)

    def test_argon2(self):
        self.assertEqual(kenali_hash(ARGON2ID).utama.nama, "argon2id")
        self.assertEqual(kenali_hash(ARGON2I).utama.nama, "argon2i")

    def test_pbkdf2_django(self):
        hasil = kenali_hash(PBKDF2_DJANGO)
        self.assertIn("PBKDF2", hasil.utama.nama)
        self.assertIn("Django", hasil.utama.nama)
        self.assertIn("600000", hasil.utama.keterangan)

    def test_scrypt(self):
        for teks in (SCRYPT_PHC, SCRYPT_WERKZEUG):
            with self.subTest(teks=teks[:12]):
                self.assertIn("scrypt", kenali_hash(teks).utama.nama)


class TestMasukanRusak(unittest.TestCase):
    def test_tidak_dikenali(self):
        for teks in ("", "   ", "bukan-hash", "halo dunia",
                     "zzzz" * 8, "abcd", "*" + "ab" * 10):
            with self.subTest(teks=teks):
                with self.assertRaises(ValueError):
                    kenali_hash(teks)

    def test_hex_panjang_aneh_ditolak(self):
        with self.assertRaises(ValueError):
            kenali_hash("ab" * 18)  # 36 hex: bukan panjang hash dikenal

    def test_format_berawalan_terpotong_ditolak(self):
        for teks in ("$2b$12$pendek", "$2b$99$" + "A" * 53,
                     "$argon2id$v=19$m=65536",
                     "$6$salt$pendek", "$5$salt$pendek",
                     "$1$salt$pendek",
                     "pbkdf2_sha256$600000$salt",
                     "$scrypt$ln=14,r=8"):
            with self.subTest(teks=teks):
                with self.assertRaises(ValueError):
                    kenali_hash(teks)

    def test_karakter_kontrol_ditolak_tanpa_digaungkan(self):
        jahat = "\x1b[31mmerah\x1b[0m"
        with self.assertRaises(ValueError) as ctx:
            kenali_hash(jahat)
        self.assertNotIn("\x1b", str(ctx.exception))
        self.assertNotIn("merah", str(ctx.exception))

    def test_hasil_tidak_memuat_masukan(self):
        hasil = kenali_hash(MD5)
        self.assertNotIn(MD5, str(hasil.ke_dict()))


if __name__ == "__main__":
    unittest.main()
