"""Unit test profil kebijakan terinspirasi NIST SP 800-63B-4.

Regresi audit malam 30 Des poin (g): angka 15/8, saring utuh,
konteks, pola berulang/berurutan, dan keluaran tanpa kata sandi.
"""

import unittest

from ujisandi.kebijakan import nilai_kebijakan


def pemeriksaan(hasil, nama):
    return next(p for p in hasil.pemeriksaan if p.nama == nama)


class TestProfilNist(unittest.TestCase):
    def test_14_karakter_faktor_tunggal_gagal_panjang(self):
        hasil = nilai_kebijakan("kuda-lari-pagi")  # tepat 14
        self.assertFalse(pemeriksaan(hasil, "panjang-minimum").lolos)
        self.assertFalse(hasil.lolos)

    def test_15_karakter_lolos_panjang(self):
        hasil = nilai_kebijakan("kuda-lari-pagi!")  # tepat 15
        self.assertTrue(pemeriksaan(hasil, "panjang-minimum").lolos)
        self.assertTrue(hasil.lolos)

    def test_8_karakter_dengan_mfa_lolos_panjang(self):
        hasil = nilai_kebijakan("kuda1234", dengan_mfa=True)
        self.assertTrue(pemeriksaan(hasil, "panjang-minimum").lolos)
        self.assertTrue(hasil.lolos)
        # Tanpa MFA, 8 karakter yang sama gagal.
        self.assertFalse(nilai_kebijakan("kuda1234").lolos)

    def test_kata_kamus_utuh_gagal_saring(self):
        hasil = nilai_kebijakan("garuda")
        self.assertFalse(
            pemeriksaan(hasil, "saring-daftar-blokir").lolos)

    def test_konteks_gagal_saring(self):
        hasil = nilai_kebijakan(
            "layanancontohku", konteks=["LayananContohKu"])
        self.assertTrue(pemeriksaan(hasil, "panjang-minimum").lolos)
        self.assertFalse(
            pemeriksaan(hasil, "saring-daftar-blokir").lolos)
        self.assertFalse(hasil.lolos)

    def test_berulang_dan_berurutan_gagal(self):
        for sandi in ("abcabcabcabcabc", "abcdefghijklmno",
                      "9876543210zyxwv"):
            hasil = nilai_kebijakan(sandi)
            self.assertFalse(
                pemeriksaan(
                    hasil, "tanpa-pola-berulang-berurutan").lolos,
                sandi)
            self.assertFalse(hasil.lolos)

    def test_keluaran_tidak_memuat_kata_sandi(self):
        # Kata sandi uji sengaja tidak muncul di teks catatan mana pun.
        sandi = "ZebraKuningMelompat99"
        hasil = nilai_kebijakan(sandi)
        self.assertNotIn(sandi, str(hasil.ke_dict()))
        self.assertNotIn(sandi.lower(), str(hasil.ke_dict()).lower())

    def test_catatan_sistem_dan_batasan_jujur(self):
        data = nilai_kebijakan("kuda-lari-pagi!").ke_dict()
        catatan = " ".join(data["catatan_sistem"]).lower()
        self.assertIn("tanpa aturan komposisi", catatan)
        self.assertIn("tanpa pergantian berkala", catatan)
        self.assertIn("64", catatan)
        self.assertIn("bukan klaim kepatuhan", data["batasan"])

    def test_kosong_ditolak(self):
        with self.assertRaises(ValueError):
            nilai_kebijakan("")


if __name__ == "__main__":
    unittest.main()


class TestRegresiAudit31DesKeyboard(unittest.TestCase):
    """Audit sore 31 Des: pola papan ketik lolos profil NIST."""

    def test_pola_keyboard_gagal_profil(self):
        for sandi in ("qwertyuiopasdfg", "1qaz2wsx3edc4rfv"):
            with self.subTest(sandi=sandi):
                hasil = nilai_kebijakan(sandi)
                self.assertFalse(pemeriksaan(
                    hasil, "tanpa-pola-berulang-berurutan").lolos)
                self.assertFalse(hasil.lolos)

    def test_frasa_kuat_tetap_lolos(self):
        self.assertTrue(
            nilai_kebijakan("buku-jendela-kopi-langit").lolos)


class TestRegresiAuditPagi1JanKeyboard(unittest.TestCase):
    """Audit pagi 1 Jan: zigzag kolom & baris shift lolos profil."""

    def test_zigzag_dan_shift_gagal_profil(self):
        for sandi in ("qazwsxedcrfvtgb", "!@#$%^&*()_+{}|"):
            with self.subTest(sandi=sandi):
                hasil = nilai_kebijakan(sandi)
                self.assertFalse(pemeriksaan(
                    hasil, "tanpa-pola-berulang-berurutan").lolos)
                self.assertFalse(hasil.lolos)

    def test_frasa_kuat_tetap_lolos(self):
        self.assertTrue(
            nilai_kebijakan("buku-jendela-kopi-langit").lolos)
