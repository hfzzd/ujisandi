"""Aturan mangling: variasi kata dasar yang paling dulu dicoba penyerang.

Orang jarang memakai kata kamus apa adanya; mereka mengkapitalkan huruf
pertama, menambah angka/tahun di belakang, mengganti huruf jadi leet
(``p@ssw0rd``), atau membalik kata. Alat audit hash yang hanya mencoba
kata dasar mentah akan melewatkan hampir semua kata sandi lemah yang
sebenarnya. Modul ini menghasilkan variasi-variasi itu secara streaming
(satu per satu, tanpa memuat semuanya ke memori) beserta nama aturannya,
supaya laporan audit bisa menyebut *pola* yang ketemu tanpa harus
menampilkan kata sandinya.

Urutan variasi disengaja dari yang paling lazim: kata asli dan bentuk
kapital-awal+akhiran dicoba jauh sebelum variasi eksotis, meniru urutan
daftar aturan John the Ripper / Hashcat pada umumnya. Duplikat di dalam
satu kata dasar dibuang (mis. kata yang sudah huruf kecil semua tidak
perlu dicoba dua kali sebagai "asli" dan "huruf-kecil").
"""

# Penggantian leet yang paling umum. Hanya satu bentuk leet penuh yang
# dihasilkan per kata (bukan semua kombinasi per huruf) — kombinasi penuh
# meledak secara eksponensial dan jarang menambah temuan nyata.
_LEET = str.maketrans({
    "a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7",
    "A": "@", "E": "3", "I": "1", "O": "0", "S": "$", "T": "7",
})

# Akhiran bawaan: angka dan tanda yang paling sering ditempelkan orang.
# Tahun tidak dimasukkan di sini agar modul ini deterministik; pemanggil
# (CLI) menambahkan tahun-tahun terakhir lewat parameter ``akhiran``.
AKHIRAN_BAWAAN = ("1", "12", "123", "1234", "12345", "!", "!!", "01", "007")


def _bentuk_dasar(kata):
    """Bentuk-bentuk dasar satu kata: (teks, nama aturan), tanpa duplikat."""
    kecil = kata.lower()
    calon = [
        (kata, "asli"),
        (kecil, "huruf-kecil"),
        (kecil.capitalize(), "kapital-awal"),
        (kata.upper(), "huruf-besar"),
        (kata[::-1], "balik"),
        (kecil.translate(_LEET), "leet"),
        (kata + kata, "ganda"),
    ]
    terlihat = set()
    hasil = []
    for teks, aturan in calon:
        if teks and teks not in terlihat:
            terlihat.add(teks)
            hasil.append((teks, aturan))
    return hasil


def variasi(kata, akhiran=AKHIRAN_BAWAAN, pakai_mangling=True):
    """Hasilkan (kandidat, nama_aturan) untuk satu kata dasar.

    Dengan ``pakai_mangling=False`` hanya kata itu sendiri yang
    dihasilkan (mode wordlist mentah). Akhiran ditempelkan ke bentuk
    huruf-kecil, kapital-awal, dan leet — tiga bentuk yang dalam praktik
    paling sering diberi angka/tahun — bukan ke semua bentuk, supaya
    jumlah kandidat tetap masuk akal untuk wordlist besar.
    """
    if not kata:
        return
    if not pakai_mangling:
        yield kata, "asli"
        return

    terlihat = set()
    bentuk = _bentuk_dasar(kata)
    for teks, aturan in bentuk:
        terlihat.add(teks)
        yield teks, aturan

    # Basis akhiran diturunkan langsung (bukan dari daftar bentuk yang
    # sudah dideduplikasi): kata yang sudah huruf kecil bentuk "asli"-nya
    # sama dengan "huruf-kecil", dan variasi huruf-kecil+akhirannya tetap
    # harus dicoba.
    kecil = kata.lower()
    basis_akhiran = [
        (kecil, "huruf-kecil"),
        (kecil.capitalize(), "kapital-awal"),
        (kecil.translate(_LEET), "leet"),
    ]
    for teks, aturan in basis_akhiran:
        for sufiks in akhiran:
            kandidat = teks + sufiks
            if kandidat not in terlihat:
                terlihat.add(kandidat)
                yield kandidat, f"{aturan}+akhiran-{sufiks}"


def akhiran_tahun(tahun_awal, tahun_akhir):
    """Akhiran tahun inklusif, mis. akhiran_tahun(2020, 2026)."""
    if tahun_akhir < tahun_awal:
        raise ValueError("tahun akhir tidak boleh sebelum tahun awal")
    if tahun_akhir - tahun_awal > 50:
        raise ValueError("rentang tahun terlalu lebar (maksimal 51 tahun)")
    return tuple(str(t) for t in range(tahun_awal, tahun_akhir + 1))
