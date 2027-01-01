"""Profil kebijakan kata sandi terinspirasi NIST SP 800-63B.

Angka-angkanya diverifikasi dari SP 800-63B-4 (final 31 Juli 2025),
bagian kata sandi (password) §3.1.1.2:

- kata sandi sebagai satu-satunya faktor: minimal 15 karakter;
- kata sandi sebagai bagian MFA: boleh lebih pendek, minimal 8;
- sistem sebaiknya menerima panjang maksimum minimal 64 karakter,
  termasuk spasi dan Unicode;
- tanpa aturan komposisi (tidak wajib campuran huruf/angka/simbol);
- tanpa pergantian berkala; ganti hanya bila ada bukti kompromi;
- kata sandi baru wajib disaring terhadap daftar blokir berisi kata
  sandi yang umum, mudah ditebak, atau pernah bocor — perbandingan
  atas kata sandi utuh, bukan potongannya.

Modul ini BUKAN klaim "patuh NIST": UjiSandi hanya memeriksa sisi kata
sandinya (panjang + penyaringan terhadap kamus ringkas lokalnya).
Daftar blokirnya jauh lebih kecil daripada korpus bocoran sungguhan,
dan ketentuan sisi sistem (rate-limit, penyimpanan hash lambat,
penerimaan paste/password manager, dst.) hanya dicatat sebagai
pengingat, tidak bisa diverifikasi dari satu kata sandi.
"""

from dataclasses import dataclass, field

from .kamus import PERINGKAT
from .kekuatan import run_keyboard

MIN_PANJANG_TUNGGAL = 15   # faktor tunggal (SP 800-63B-4 §3.1.1.2)
MIN_PANJANG_MFA = 8        # bagian dari MFA
MAKS_PANJANG_MINIMAL = 64  # sistem sebaiknya menerima setidaknya ini

CATATAN_SISTEM = (
    "Tanpa aturan komposisi: jangan wajibkan campuran huruf besar/"
    "kecil, angka, dan simbol — panjang dan penyaringan yang bekerja.",
    "Tanpa pergantian berkala: ganti kata sandi hanya bila ada bukti "
    "kompromi, bukan karena kalender.",
    f"Terima panjang maksimum setidaknya {MAKS_PANJANG_MINIMAL} "
    "karakter, termasuk spasi dan Unicode, tanpa pemotongan diam-diam.",
    "Izinkan paste dan pengelola kata sandi (password manager).",
    "Batasi percobaan masuk yang gagal (rate-limit) dan simpan hash "
    "dengan algoritma lambat ber-salt (argon2id/bcrypt/scrypt).",
)


@dataclass
class Pemeriksaan:
    nama: str
    lolos: bool
    keterangan: str


@dataclass
class HasilKebijakan:
    profil: str = "nist-800-63b"
    dengan_mfa: bool = False
    panjang: int = 0
    pemeriksaan: list = field(default_factory=list)
    catatan_sistem: list = field(default_factory=lambda: list(CATATAN_SISTEM))

    @property
    def lolos(self):
        return all(p.lolos for p in self.pemeriksaan)

    def ke_dict(self):
        # Kata sandinya sendiri tidak pernah ikut.
        return {
            "profil": self.profil,
            "dengan_mfa": self.dengan_mfa,
            "panjang": self.panjang,
            "lolos": self.lolos,
            "pemeriksaan": [
                {"nama": p.nama, "lolos": p.lolos,
                 "keterangan": p.keterangan}
                for p in self.pemeriksaan
            ],
            "catatan_sistem": list(self.catatan_sistem),
            "batasan": (
                "Profil terinspirasi NIST SP 800-63B-4, bukan klaim "
                "kepatuhan: penyaringan memakai kamus ringkas lokal, "
                "bukan korpus bocoran, dan ketentuan sisi sistem "
                "tidak terverifikasi dari sini."),
        }


def _berulang(sandi):
    """Seluruh kata sandi berupa pengulangan satu blok pendek."""
    n = len(sandi)
    for ukuran in range(1, n // 2 + 1):
        if n % ukuran == 0 and sandi[:ukuran] * (n // ukuran) == sandi:
            return True
    return False


def _berurutan(sandi):
    """Mengandung deret menaik/menurun panjang (abcd..., 9876...)."""
    teks = sandi.lower()
    jalan = 1
    arah = 0
    for a, b in zip(teks, teks[1:]):
        selisih = ord(b) - ord(a)
        if selisih in (1, -1) and a.isalnum() and b.isalnum():
            if selisih == arah:
                jalan += 1
            else:
                arah, jalan = selisih, 2
            if jalan >= 6:
                return True
        else:
            arah, jalan = 0, 1
    return False


def _pola_keyboard(sandi):
    """Sebagian besar kata sandi berupa pola papan ketik QWERTY.

    Contoh yang wajib gagal: qwertyuiopasdfg (dua run baris),
    1qaz2wsx3edc4rfv (empat run kolom), qazwsxedcrfvtgb (walk
    zigzag antar kolom), dan baris simbol shift !@#$%^&*()_+{}|
    (tombol dasarnya 1234567890-=[]\\). Satu run pendek di tengah
    kata sandi acak panjang tidak menggagalkan profil sendirian;
    penalti skornya ditangani mesin kekuatan.
    """
    runs, tercakup = run_keyboard(sandi)
    return tercakup >= 8 and tercakup >= 0.7 * len(sandi)


def nilai_kebijakan(sandi, dengan_mfa=False, konteks=()):
    """Periksa satu kata sandi terhadap profil terinspirasi NIST.

    ``konteks`` adalah kata khas layanan/pengguna (nama layanan, nama
    pengguna) yang ikut disaring sebagai kata mudah ditebak.
    """
    if not sandi:
        raise ValueError("kata sandi kosong")
    minimum = MIN_PANJANG_MFA if dengan_mfa else MIN_PANJANG_TUNGGAL
    hasil = HasilKebijakan(dengan_mfa=dengan_mfa, panjang=len(sandi))

    hasil.pemeriksaan.append(Pemeriksaan(
        nama="panjang-minimum",
        lolos=len(sandi) >= minimum,
        keterangan=(
            f"panjang {len(sandi)} karakter; minimum {minimum} untuk "
            + ("kata sandi bagian MFA" if dengan_mfa
               else "kata sandi faktor tunggal")
            + " (SP 800-63B-4 §3.1.1.2)")))

    utuh = sandi.lower()
    konteks_bersih = {k.strip().lower() for k in konteks if k.strip()}
    di_blokir = utuh in PERINGKAT or utuh in konteks_bersih
    hasil.pemeriksaan.append(Pemeriksaan(
        nama="saring-daftar-blokir",
        lolos=not di_blokir,
        keterangan=(
            "kata sandi utuh ada di daftar blokir lokal (kata umum/"
            "konteks); tolak dan beri tahu alasannya"
            if di_blokir else
            "kata sandi utuh tidak ada di daftar blokir lokal "
            "(kamus ringkas; bukan korpus bocoran)")))

    pola = (_berulang(sandi) or _berurutan(sandi)
            or _pola_keyboard(sandi))
    hasil.pemeriksaan.append(Pemeriksaan(
        nama="tanpa-pola-berulang-berurutan",
        lolos=not pola,
        keterangan=(
            "berupa pengulangan, deret berurutan, atau pola papan "
            "ketik yang mudah ditebak; "
            "kategori ini termasuk yang wajib disaring"
            if pola else
            "bukan pengulangan blok, deret berurutan panjang, "
            "atau pola papan ketik")))
    return hasil
