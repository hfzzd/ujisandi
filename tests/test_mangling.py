import unittest

from ujisandi.mangling import akhiran_tahun, variasi


class TestVariasi(unittest.TestCase):
    def test_bentuk_dasar_dan_aturan(self):
        hasil = dict(variasi("sayang", akhiran=()))
        self.assertEqual(hasil["sayang"], "asli")
        self.assertEqual(hasil["Sayang"], "kapital-awal")
        self.assertEqual(hasil["SAYANG"], "huruf-besar")
        self.assertEqual(hasil["gnayas"], "balik")
        self.assertEqual(hasil["$@y@ng"], "leet")
        self.assertEqual(hasil["sayangsayang"], "ganda")

    def test_tanpa_duplikat(self):
        kandidat = [k for k, _ in variasi("Sayang")]
        self.assertEqual(len(kandidat), len(set(kandidat)))

    def test_akhiran_ke_bentuk_umum_saja(self):
        hasil = dict(variasi("bandung", akhiran=("2025",)))
        self.assertEqual(hasil["bandung2025"], "huruf-kecil+akhiran-2025")
        self.assertEqual(hasil["Bandung2025"], "kapital-awal+akhiran-2025")
        self.assertNotIn("BANDUNG2025", hasil)
        self.assertNotIn("gnudnab2025", hasil)

    def test_tanpa_mangling_hanya_asli(self):
        self.assertEqual(list(variasi("Sayang123", pakai_mangling=False)),
                         [("Sayang123", "asli")])

    def test_kata_kosong_tidak_menghasilkan(self):
        self.assertEqual(list(variasi("")), [])

    def test_akhiran_tahun(self):
        self.assertEqual(akhiran_tahun(2024, 2026),
                         ("2024", "2025", "2026"))
        with self.assertRaises(ValueError):
            akhiran_tahun(2026, 2024)
        with self.assertRaises(ValueError):
            akhiran_tahun(1900, 2026)


if __name__ == "__main__":
    unittest.main()
