import base64
import hashlib
import unittest

from ujisandi.audit import FormatTidakDidukung, audit_hash, buat_pemeriksa


def md5(teks):
    return hashlib.md5(teks.encode()).hexdigest()


class TestAuditHex(unittest.TestCase):
    def test_ketemu_lewat_mangling(self):
        hasil = audit_hash(md5("Sayang2025"), ["cinta", "sayang"],
                           akhiran=("2025",))
        self.assertTrue(hasil.ditemukan)
        self.assertEqual(hasil.aturan, "kapital-awal+akhiran-2025")
        self.assertEqual(hasil.algoritma, "MD5")
        # Plaintext tidak bocor ke keluaran bawaan.
        self.assertNotIn("kata_sandi", hasil.ke_dict())
        self.assertNotIn("Sayang2025", str(hasil.ke_dict()))

    def test_tampilkan_eksplisit(self):
        hasil = audit_hash(md5("rahasia"), ["rahasia"])
        self.assertEqual(hasil.ke_dict(tampilkan=True)["kata_sandi"],
                         "rahasia")

    def test_tidak_ketemu(self):
        hasil = audit_hash(md5("frasa-yang-tidak-ada-di-daftar"),
                           ["sayang", "bandung"])
        self.assertFalse(hasil.ditemukan)
        self.assertEqual(hasil.jumlah_kata, 2)
        self.assertGreater(hasil.jumlah_dicoba, 2)

    def test_tanpa_mangling(self):
        hasil = audit_hash(md5("Sayang123"), ["sayang"],
                           pakai_mangling=False)
        self.assertFalse(hasil.ditemukan)

    def test_batas_kandidat(self):
        hasil = audit_hash(md5("tidak-akan-ketemu"), ["sayang"] * 100,
                           maks_kandidat=10)
        self.assertTrue(hasil.batas_tercapai)
        self.assertEqual(hasil.jumlah_dicoba, 10)

    def test_algoritma_eksplisit_sha3(self):
        target = hashlib.sha3_256(b"garuda").hexdigest()
        hasil = audit_hash(target, ["garuda"], algoritma="sha3-256")
        self.assertTrue(hasil.ditemukan)
        self.assertEqual(hasil.algoritma, "SHA3-256")
        # Tanpa menyebut algoritma, 64 hex diasumsikan SHA-256: tidak ketemu.
        self.assertFalse(audit_hash(target, ["garuda"]).ditemukan)

    def test_algoritma_salah_panjang(self):
        with self.assertRaises(ValueError):
            buat_pemeriksa(md5("x"), algoritma="sha256")
        with self.assertRaises(ValueError):
            buat_pemeriksa(md5("x"), algoritma="ntlm")


class TestAuditFormatBerlabel(unittest.TestCase):
    def test_mysql41(self):
        target = "*" + hashlib.sha1(
            hashlib.sha1(b"rahasia").digest()).hexdigest().upper()
        hasil = audit_hash(target, ["rahasia"])
        self.assertTrue(hasil.ditemukan)
        self.assertEqual(hasil.algoritma, "MySQL41")

    def test_pbkdf2_django(self):
        dk = hashlib.pbkdf2_hmac("sha256", b"p@$$w0rd", b"garam", 1000)
        target = "pbkdf2_sha256$1000$garam$" + base64.b64encode(dk).decode()
        hasil = audit_hash(target, ["password"])
        self.assertTrue(hasil.ditemukan)
        self.assertEqual(hasil.aturan, "leet")

    def test_pbkdf2_passlib(self):
        dk = hashlib.pbkdf2_hmac("sha256", b"bandung", b"garam", 1000)
        ab64 = lambda b: base64.b64encode(b).decode().replace("+", ".").rstrip("=")
        target = f"$pbkdf2-sha256$1000${ab64(b'garam')}${ab64(dk)}"
        self.assertTrue(audit_hash(target, ["bandung"]).ditemukan)

    def test_scrypt_werkzeug(self):
        dk = hashlib.scrypt(b"Bandung123", salt=b"garam", n=1024, r=8,
                            p=1, dklen=64)
        target = f"scrypt:1024:8:1$garam${dk.hex()}"
        hasil = audit_hash(target, ["bandung"])
        self.assertTrue(hasil.ditemukan)
        self.assertEqual(hasil.aturan, "kapital-awal+akhiran-123")

    def test_scrypt_phc(self):
        dk = hashlib.scrypt(b"garuda", salt=b"garam", n=1024, r=8, p=1,
                            dklen=32)
        b64 = lambda b: base64.b64encode(b).decode().rstrip("=")
        target = f"$scrypt$ln=10,r=8,p=1${b64(b'garam')}${b64(dk)}"
        self.assertTrue(audit_hash(target, ["garuda"]).ditemukan)

    def test_scrypt_parameter_raksasa_ditolak(self):
        target = "$scrypt$ln=30,r=8,p=1$Z2FyYW0$" + "A" * 43
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa(target)


class TestPengerasanAudit(unittest.TestCase):
    """Regresi audit pagi 30 Des: parameter/target jahat harus ditolak
    sebelum satu kandidat pun dicoba."""

    def test_pbkdf2_iterasi_raksasa_ditolak(self):
        dk = base64.b64encode(b"x" * 32).decode()
        target = f"pbkdf2_sha256$999999999$garam${dk}"
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa(target)

    def test_pbkdf2_iterasi_di_atas_batas_ditolak(self):
        dk = base64.b64encode(b"x" * 32).decode()
        target = f"pbkdf2_sha256$10000001$garam${dk}"
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa(target)

    def test_scrypt_p_raksasa_ditolak(self):
        target = "scrypt:1024:8:1000000$garam$" + "ab" * 32
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa(target)

    def test_scrypt_kerja_total_berat_ditolak(self):
        # p masih di bawah batas p, tetapi 128*r*N*p melewati batas
        # kerja total (memori 128 MiB x p=200).
        target = "scrypt:131072:8:200$garam$" + "ab" * 32
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa(target)

    def test_pbkdf2_target_satu_byte_ditolak(self):
        # Dulu target 1 byte melaporkan kata salah sebagai ditemukan.
        dk = hashlib.pbkdf2_hmac("sha256", b"rahasia", b"garam", 1000,
                                 dklen=1)
        target = "pbkdf2_sha256$1000$garam$" + base64.b64encode(dk).decode()
        with self.assertRaises(ValueError):
            audit_hash(target, ["kata103"])

    def test_scrypt_target_dua_byte_ditolak(self):
        target = "scrypt:1024:8:1$garam$abcd"
        with self.assertRaises(ValueError):
            buat_pemeriksa(target)

    def test_scrypt_phc_target_pendek_ditolak(self):
        b64 = lambda b: base64.b64encode(b).decode().rstrip("=")
        target = f"$scrypt$ln=10,r=8,p=1${b64(b'garam')}${b64(b'abcd')}"
        with self.assertRaises(ValueError):
            buat_pemeriksa(target)

    def test_algoritma_untuk_format_berlabel_ditolak(self):
        dk = hashlib.pbkdf2_hmac("sha256", b"bandung", b"garam", 1000)
        target = "pbkdf2_sha256$1000$garam$" + base64.b64encode(dk).decode()
        with self.assertRaises(ValueError):
            buat_pemeriksa(target, algoritma="md5")


class TestFormatTidakDidukung(unittest.TestCase):
    def test_bcrypt_dan_argon2_dijelaskan(self):
        for target in (
                "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
                "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"):
            with self.assertRaises(FormatTidakDidukung):
                buat_pemeriksa(target)

    def test_crypt_unix_dijelaskan(self):
        with self.assertRaises(FormatTidakDidukung):
            buat_pemeriksa("$6$saltstring$hashhashhash")

    def test_masukan_ngawur(self):
        with self.assertRaises(ValueError):
            buat_pemeriksa("bukan hash sama sekali")
        with self.assertRaises(ValueError):
            buat_pemeriksa("")


if __name__ == "__main__":
    unittest.main()
