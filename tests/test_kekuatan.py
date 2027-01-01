"""Unit test mesin penilaian kekuatan kata sandi."""

import json
import unittest

from ujisandi.kekuatan import nilai


def jenis_temuan(hasil):
    return {t.jenis for t in hasil.temuan}


class TestSkorDasar(unittest.TestCase):
    def test_kata_sandi_klasik_skor_rendah(self):
        for sandi in ("password", "123456", "qwerty123", "iloveyou",
                      "sayang123", "indonesia2024", "kucing123"):
            with self.subTest(sandi=sandi):
                self.assertLessEqual(nilai(sandi).skor, 1)

    def test_frasa_panjang_skor_tinggi(self):
        hasil = nilai("buku jendela kopi langit sepeda hujan")
        self.assertGreaterEqual(hasil.skor, 3)
        self.assertIn("frasa", jenis_temuan(hasil))

    def test_frasa_tiga_kata_cukup_kuat(self):
        self.assertGreaterEqual(nilai("buku jendela kopi").skor, 3)

    def test_acak_panjang_skor_tinggi(self):
        self.assertGreaterEqual(nilai("Xk9#mQ2$vL8pR4nW").skor, 3)

    def test_label_dan_saran_selalu_ada(self):
        hasil = nilai("password")
        self.assertEqual(hasil.label, "Sangat lemah")
        self.assertTrue(hasil.saran)
        self.assertEqual(
            set(hasil.waktu_retak),
            {"online_dibatasi", "online_tanpa_batas",
             "offline_hash_lambat", "offline_hash_cepat"})


class TestDeteksiPola(unittest.TestCase):
    def test_leet_terdeteksi_kamus(self):
        for sandi in ("P@ssw0rd", "p@55w0rd", "5ay4ng"):
            with self.subTest(sandi=sandi):
                hasil = nilai(sandi)
                self.assertIn("kamus", jenis_temuan(hasil))
                self.assertLessEqual(hasil.skor, 1)

    def test_urutan_terdeteksi(self):
        for sandi in ("abcdefghij", "zyxwvuts", "9876543210"):
            with self.subTest(sandi=sandi):
                self.assertIn("urutan", jenis_temuan(nilai(sandi)))

    def test_keyboard_terdeteksi(self):
        for sandi in ("qwertyuiop", "asdfghjkl", "poiuytrewq"):
            with self.subTest(sandi=sandi):
                self.assertIn("keyboard", jenis_temuan(nilai(sandi)))

    def test_pengulangan_terdeteksi(self):
        for sandi in ("abcabcabcabc", "aaaaaaaaaaaa", "1212121212"):
            with self.subTest(sandi=sandi):
                self.assertIn("pengulangan", jenis_temuan(nilai(sandi)))

    def test_tanggal_terdeteksi(self):
        # Berstrip, format ISO, dan rapat 8 digit semuanya tanggal utuh;
        # tanggal berstrip pernah salah dinilai kuat (regex berhenti
        # di tengah), jadi ketiganya dikunci di sini.
        for sandi in ("17-08-1945", "1945-08-17", "17081945",
                      "17/08/45"):
            with self.subTest(sandi=sandi):
                hasil = nilai(sandi)
                self.assertIn("tanggal", jenis_temuan(hasil))
                self.assertLessEqual(hasil.skor, 1)

    def test_tahun_terdeteksi(self):
        hasil = nilai("tahun1998")
        self.assertIn("tahun", jenis_temuan(hasil))

    def test_info_pribadi_terdeteksi(self):
        hasil = nilai("bandung1998", info_pribadi=["bandung"])
        self.assertIn("info_pribadi", jenis_temuan(hasil))
        self.assertLessEqual(hasil.skor, 1)

    def test_info_pribadi_leet_terdeteksi(self):
        hasil = nilai("b4ndung!x", info_pribadi=["bandung"])
        self.assertIn("info_pribadi", jenis_temuan(hasil))


class TestKeamananKeluaran(unittest.TestCase):
    def test_dict_tidak_memuat_kata_sandi(self):
        sandi = "sayang123"
        teks = json.dumps(nilai(sandi).ke_dict(), ensure_ascii=False)
        self.assertNotIn(sandi, teks)

    def test_temuan_tidak_mengutip_kata_sandi(self):
        sandi = "bandung1998"
        hasil = nilai(sandi, info_pribadi=["bandung"])
        for temuan in hasil.temuan:
            self.assertNotIn(sandi, temuan.keterangan)
        for saran in hasil.saran:
            self.assertNotIn(sandi, saran)

    def test_kosong_ditolak(self):
        with self.assertRaises(ValueError):
            nilai("")

    def test_terlalu_panjang_ditolak(self):
        with self.assertRaises(ValueError):
            nilai("a" * 257)


if __name__ == "__main__":
    unittest.main()


class TestRegresiAudit31DesKeyboard(unittest.TestCase):
    """Audit sore 31 Des: gabungan run papan ketik lolos skor 4."""

    def test_gabungan_run_baris_skor_rendah(self):
        hasil = nilai("qwertyuiopasdfg")
        self.assertIn("keyboard", jenis_temuan(hasil))
        self.assertLessEqual(hasil.skor, 1)

    def test_gabungan_run_kolom_skor_rendah(self):
        hasil = nilai("1qaz2wsx3edc4rfv")
        self.assertIn("keyboard", jenis_temuan(hasil))
        self.assertLessEqual(hasil.skor, 2)

    def test_frasa_kuat_tetap_skor_tinggi(self):
        self.assertGreaterEqual(
            nilai("buku jendela kopi langit sepeda hujan").skor, 3)


class TestRegresiAuditPagi1JanKeyboard(unittest.TestCase):
    """Audit pagi 1 Jan: zigzag kolom & baris shift lolos skor 4."""

    def test_walk_zigzag_kolom_skor_rendah(self):
        hasil = nilai("qazwsxedcrfvtgb")
        self.assertIn("keyboard", jenis_temuan(hasil))
        self.assertLessEqual(hasil.skor, 1)

    def test_baris_simbol_shift_skor_rendah(self):
        hasil = nilai("!@#$%^&*()_+{}|")
        self.assertIn("keyboard", jenis_temuan(hasil))
        self.assertLessEqual(hasil.skor, 1)

    def test_frasa_kuat_tetap_skor_tinggi(self):
        self.assertGreaterEqual(
            nilai("buku jendela kopi langit sepeda hujan").skor, 3)
