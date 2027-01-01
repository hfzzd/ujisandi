"""Mesin penilaian kekuatan kata sandi.

Pendekatan ala zxcvbn yang disederhanakan: perkirakan jumlah tebakan
yang dibutuhkan penyerang cerdas yang mencoba pola-pola termurah lebih
dulu (kata kamus, variasi leet/kapital, akhiran angka/tahun, urutan,
pengulangan, pola papan ketik, tanggal, info pribadi), lalu ambil
perkiraan termurah di antara pola-pola itu dan brute-force murni.
Skor 0-4 mengikuti ambang zxcvbn atas jumlah tebakan.

Kata sandi tidak pernah disimpan, dicatat, atau dimasukkan ke hasil:
temuan hanya menyebut jenis polanya, bukan potongan kata sandinya.
"""

import math
import re
from dataclasses import dataclass, field

from .kamus import PERINGKAT

MAKS_PANJANG = 256

_LEET = str.maketrans({
    "4": "a", "@": "a", "8": "b", "3": "e", "6": "g", "1": "i",
    "!": "i", "|": "l", "0": "o", "5": "s", "$": "s", "7": "t",
    "+": "t", "2": "z",
})

_BARIS_KEYBOARD = (
    "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./",
)
# Kolom papan ketik QWERTY: pola seperti 1qaz2wsx3edc4rfv adalah
# gabungan kolom-kolom ini, bukan satu baris.
_KOLOM_KEYBOARD = (
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb",
    "6yhn", "7ujm", "8ik", "9ol", "0p", "-[;/", "=]'", "\\",
)
_DERET_KEYBOARD = _BARIS_KEYBOARD + _KOLOM_KEYBOARD

# Karakter shift dipetakan ke tombol dasarnya: baris simbol
# !@#$%^&*()_+{}| adalah tombol yang sama dengan 1234567890-=[]\,
# jadi pola papan ketiknya harus terdeteksi sama persis.
_SHIFT_KE_DASAR = str.maketrans({
    "~": "`", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
    "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "-",
    "+": "=", "{": "[", "}": "]", "|": "\\", ":": ";", '"': "'",
    "<": ",", ">": ".", "?": "/",
})

# Koordinat tiap tombol untuk deteksi walk zigzag: (garis, posisi)
# pada sumbu kolom dan pada sumbu baris.
_POSISI_KOLOM = {
    c: (garis, posisi)
    for garis, kolom in enumerate(_KOLOM_KEYBOARD)
    for posisi, c in enumerate(kolom)
}
_POSISI_BARIS = {
    c: (garis, posisi)
    for garis, baris in enumerate(_BARIS_KEYBOARD)
    for posisi, c in enumerate(baris)
}

LABEL_SKOR = ("Sangat lemah", "Lemah", "Sedang", "Kuat", "Sangat kuat")

# Tebakan per detik untuk skenario retak (perkiraan kasar, orde magnitudo).
SKENARIO = {
    "online_dibatasi": 100 / 3600,      # login dibatasi rate-limit
    "online_tanpa_batas": 10,           # login tanpa rate-limit
    "offline_hash_lambat": 1e4,         # bcrypt/argon2 di GPU
    "offline_hash_cepat": 1e10,         # MD5/SHA-1 tanpa salt di GPU
}


@dataclass
class Temuan:
    jenis: str
    keterangan: str


@dataclass
class Hasil:
    skor: int
    label: str
    entropi_bit: float
    tebakan_log10: float
    panjang: int
    temuan: list = field(default_factory=list)
    saran: list = field(default_factory=list)
    waktu_retak: dict = field(default_factory=dict)

    def ke_dict(self):
        return {
            "skor": self.skor,
            "label": self.label,
            "entropi_bit": round(self.entropi_bit, 1),
            "tebakan_log10": round(self.tebakan_log10, 2),
            "panjang": self.panjang,
            "temuan": [
                {"jenis": t.jenis, "keterangan": t.keterangan}
                for t in self.temuan
            ],
            "saran": list(self.saran),
            "waktu_retak": dict(self.waktu_retak),
        }


def _pool(sandi):
    pool = 0
    if any(c.islower() for c in sandi):
        pool += 26
    if any(c.isupper() for c in sandi):
        pool += 26
    if any(c.isdigit() for c in sandi):
        pool += 10
    if any(c == " " for c in sandi):
        pool += 1
    if any(not c.isalnum() and c != " " for c in sandi):
        pool += 33
    if any(ord(c) > 127 for c in sandi):
        pool += 100
    return max(pool, 1)


def _log10_tebakan_bruteforce(sandi):
    return len(sandi) * math.log10(_pool(sandi))


def _normalisasi(sandi):
    return sandi.lower().translate(_LEET)


def _faktor_kapital(sandi):
    huruf = [c for c in sandi if c.isalpha()]
    if not huruf or all(c.islower() for c in huruf):
        return 1
    if all(c.isupper() for c in huruf):
        return 2
    if huruf[0].isupper() and all(c.islower() for c in huruf[1:]):
        return 2
    return 8


def _kandidat_kamus(sandi, temuan):
    """Kata kamus (termasuk versi leet) + akhiran angka/simbol."""
    terbaik = None
    for norm, faktor_leet in ((sandi.lower(), 1), (_normalisasi(sandi), 8)):
        for kata, peringkat in PERINGKAT.items():
            if len(kata) < 3 or kata not in norm:
                continue
            sisa = norm.replace(kata, "", 1)
            sisa_huruf = [c for c in sisa if c.isalpha()]
            sisa_angka = [c for c in sisa if c.isdigit()]
            sisa_simbol = [c for c in sisa if not c.isalnum()]
            tebakan = peringkat * _faktor_kapital(sandi) * faktor_leet
            tebakan *= 10 ** len(sisa_angka)
            tebakan *= 10 ** len(sisa_simbol)
            if sisa_huruf:
                tebakan *= 26 ** len(sisa_huruf)
            log10 = math.log10(max(tebakan, 1))
            if terbaik is None or log10 < terbaik:
                terbaik = log10
    if terbaik is not None:
        temuan.append(Temuan(
            "kamus",
            "Mengandung kata umum dari kamus kata sandi bocor; penyerang "
            "mencoba kata-kata ini paling dulu."))
    return terbaik


def _kandidat_frasa(sandi, temuan):
    """Frasa beberapa kata (passphrase) dinilai per kata, bukan per huruf."""
    bagian = [b for b in re.split(r"[\s\-_]+", _normalisasi(sandi)) if b]
    if len(bagian) < 3:
        return None
    kata = [b.strip("0123456789!@#$%^&*") for b in bagian]
    if not all(len(k) >= 2 and k.isalpha() for k in kata):
        return None
    # Tiap kata dianggap dipilih dari kosakata efektif ~2048 kata.
    temuan.append(Temuan(
        "frasa",
        "Berbentuk frasa beberapa kata; kekuatannya datang dari jumlah "
        "kata dan ketidakumumannya, bukan dari simbol."))
    return len(kata) * math.log10(2048)


def _run_terpanjang(sandi, alfabet):
    """Panjang run berurutan (naik/turun) terpanjang dalam alfabet."""
    posisi = {c: i for i, c in enumerate(alfabet)}
    terbaik = kini = 1
    arah = 0
    for a, b in zip(sandi, sandi[1:]):
        if a in posisi and b in posisi and abs(posisi[b] - posisi[a]) == 1:
            arah_baru = 1 if posisi[b] > posisi[a] else -1
            kini = kini + 1 if arah_baru == arah else 2
            arah = arah_baru
        else:
            kini, arah = 1, 0
        terbaik = max(terbaik, kini)
    return terbaik


def _panjang_walk(teks, awal, posisi_tombol):
    """Panjang walk zigzag mulai di ``awal`` pada satu sumbu, atau 0.

    Walk adalah gabungan potongan (chunk) pasangan/tripel tombol
    berurutan pada garis-garis yang bersebelahan: tiap chunk berjalan
    searah pada satu kolom/baris, chunk berikutnya pindah ke
    kolom/baris sebelahnya (arah jalan boleh sama atau berbalik,
    pola ular). Contoh kolom: qaz|wsx|edc|rfv|tgb, qa|ws|ed|rf,
    qaz|xsw|edc. Contoh baris: qwe|asd|zxc. Minimal dua chunk dan
    enam karakter supaya kata biasa tidak ikut tertangkap.
    """
    i = awal
    garis_sebelumnya = None
    langkah_garis = 0
    chunk = 0
    while i + 1 < len(teks):
        pertama = posisi_tombol.get(teks[i])
        kedua = posisi_tombol.get(teks[i + 1])
        if pertama is None or kedua is None:
            break
        garis, posisi = pertama
        if kedua[0] != garis or abs(kedua[1] - posisi) != 1:
            break
        if garis_sebelumnya is not None:
            if langkah_garis == 0:
                if abs(garis - garis_sebelumnya) != 1:
                    break
                langkah_garis = garis - garis_sebelumnya
            elif garis != garis_sebelumnya + langkah_garis:
                break
        arah = kedua[1] - posisi
        j = i + 2
        posisi_terakhir = kedua[1]
        while j < len(teks):
            berikut = posisi_tombol.get(teks[j])
            if (berikut is None or berikut[0] != garis
                    or berikut[1] != posisi_terakhir + arah):
                break
            posisi_terakhir = berikut[1]
            j += 1
        chunk += 1
        garis_sebelumnya = garis
        i = j
    if chunk >= 2 and i - awal >= 6:
        return i - awal
    return 0


def run_keyboard(sandi):
    """Segmentasi pola papan ketik: daftar panjang run >= 4.

    Run adalah potongan berurutan (maju/mundur) pada satu baris atau
    kolom QWERTY, atau satu walk zigzag antar kolom/baris
    (qazwsxedcrfvtgb). Karakter shift dinilai sebagai tombol
    dasarnya, jadi !@#$%^&*()_+{}| terbaca sama dengan
    1234567890-=[]\\. Segmentasi serakah dari kiri mengambil pola
    terpanjang di tiap posisi, jadi gabungan beberapa run seperti
    qwertyuiop+asdfg atau 1qaz+2wsx+3edc+4rfv terhitung sebagai
    beberapa pola murah, bukan satu run panjang ditambah sisa acak.
    Mengembalikan (daftar_panjang_run, jumlah_karakter_tercakup).
    """
    rendah = sandi.lower().translate(_SHIFT_KE_DASAR)
    deret = _DERET_KEYBOARD + tuple(d[::-1] for d in _DERET_KEYBOARD)
    runs = []
    tercakup = 0
    i = 0
    while i < len(rendah):
        terpanjang = 0
        for d in deret:
            maks = min(len(d), len(rendah) - i)
            for panjang in range(maks, max(terpanjang, 3), -1):
                if rendah[i:i + panjang] in d:
                    terpanjang = panjang
                    break
        terpanjang = max(
            terpanjang,
            _panjang_walk(rendah, i, _POSISI_KOLOM),
            _panjang_walk(rendah, i, _POSISI_BARIS))
        if terpanjang >= 4:
            runs.append(terpanjang)
            tercakup += terpanjang
            i += terpanjang
        else:
            i += 1
    return runs, tercakup


def _kandidat_urutan(sandi, temuan):
    rendah = sandi.lower()
    run = max(
        _run_terpanjang(rendah, "abcdefghijklmnopqrstuvwxyz"),
        _run_terpanjang(rendah, "0123456789"),
    )
    runs, tercakup = run_keyboard(sandi)
    if runs and tercakup > run:
        temuan.append(Temuan(
            "keyboard",
            "Mengandung pola papan ketik berurutan yang sangat umum dicoba."))
        # Tiap run/walk murah ditebak (titik awal + arah + pola
        # belokan); tiap karakter pola hanya menambah sedikit
        # pilihan panjang/arah, jauh di bawah karakter acak.
        # Karakter di luar pola tetap dinilai per karakter.
        sisa = len(sandi) - tercakup
        return (len(runs) * math.log10(60)
                + tercakup * math.log10(1.5)
                + sisa * math.log10(36))
    if run >= 4:
        temuan.append(Temuan(
            "urutan",
            "Mengandung urutan huruf/angka berurutan yang mudah ditebak."))
        sisa = len(sandi) - run
        return math.log10(50 * max(run, 1)) + sisa * math.log10(36)
    return None


def _kandidat_pengulangan(sandi, temuan):
    n = len(sandi)
    for panjang_basis in range(1, n // 2 + 1):
        if n % panjang_basis:
            continue
        basis = sandi[:panjang_basis]
        if basis * (n // panjang_basis) == sandi:
            temuan.append(Temuan(
                "pengulangan",
                "Seluruhnya pengulangan pola yang sama; yang perlu "
                "ditebak hanya polanya sekali."))
            return _log10_tebakan_bruteforce(basis) + math.log10(
                n // panjang_basis)
    if len(set(sandi)) <= 2 and n >= 6:
        temuan.append(Temuan(
            "pengulangan",
            "Hanya memakai satu-dua karakter berbeda yang diulang-ulang."))
        return math.log10(100 * n)
    return None


def _kandidat_tanggal(sandi, temuan):
    tahun = re.search(r"(19|20)\d{2}", sandi)
    # Tanggal utuh saja: berstrip (17-08-1945 / 1945-08-17) atau rapat
    # 8 digit (17081945). Pemisah yang opsional membuat regex lama
    # berhenti di tengah ("17-08") dan tanggal berstrip dinilai kuat.
    tanggal = re.search(
        r"(?<!\d)(?:"
        r"(?:0?[1-9]|[12]\d|3[01])[-/._ ](?:0?[1-9]|1[0-2])[-/._ ]"
        r"(?:(?:19|20)\d{2}|\d{2})"
        r"|(?:19|20)\d{2}[-/._ ](?:0?[1-9]|1[0-2])[-/._ ]"
        r"(?:0?[1-9]|[12]\d|3[01])"
        r"|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2}"
        r")(?!\d)", sandi)
    if tanggal:
        temuan.append(Temuan(
            "tanggal",
            "Mengandung tanggal; tanggal lahir/anniversary adalah tebakan "
            "awal penyerang yang mengenalmu."))
        sisa = len(sandi) - len(tanggal.group(0))
        return math.log10(365 * 100) + sisa * math.log10(36)
    if tahun:
        temuan.append(Temuan(
            "tahun",
            "Mengandung tahun; akhiran tahun sangat umum dan murah dicoba."))
        sisa = len(sandi) - 4
        return math.log10(200) + sisa * math.log10(36)
    return None


def _kandidat_pribadi(sandi, info_pribadi, temuan):
    norm = _normalisasi(sandi)
    for token in info_pribadi:
        token_norm = _normalisasi(str(token).strip())
        if len(token_norm) >= 3 and token_norm in norm:
            temuan.append(Temuan(
                "info_pribadi",
                "Mengandung info pribadi (nama/tanggal/kota) yang mudah "
                "diketahui penyerang dari media sosial."))
            sisa = len(sandi) - len(token_norm)
            return math.log10(20) + sisa * math.log10(36)
    return None


def format_durasi(detik):
    if detik < 1:
        return "sekejap"
    satuan = (
        (60, "detik"), (3600, "menit"), (86400, "jam"),
        (86400 * 30, "hari"), (86400 * 365, "bulan"),
        (86400 * 365 * 100, "tahun"), (86400 * 365 * 10000, "abad"),
    )
    batas_sebelumnya = 1
    for batas, nama in satuan:
        if detik < batas:
            nilai = detik / batas_sebelumnya
            return f"sekitar {nilai:,.0f} {nama}".replace(",", ".")
        batas_sebelumnya = batas
    return "lebih dari sepuluh ribu tahun"


def _skor_dari_log10(log10_tebakan):
    if log10_tebakan < 3:
        return 0
    if log10_tebakan < 6:
        return 1
    if log10_tebakan < 8:
        return 2
    if log10_tebakan < 10:
        return 3
    return 4


def nilai(sandi, info_pribadi=()):
    """Nilai kekuatan satu kata sandi. Tidak menyimpan apa pun."""
    if not isinstance(sandi, str) or not sandi:
        raise ValueError("kata sandi kosong")
    if len(sandi) > MAKS_PANJANG:
        raise ValueError(f"kata sandi melebihi {MAKS_PANJANG} karakter")

    temuan = []
    kandidat = [_log10_tebakan_bruteforce(sandi)]
    frasa = _kandidat_frasa(sandi, temuan)
    if frasa is not None:
        kandidat.append(frasa)
    fungsi_lain = (_kandidat_urutan, _kandidat_pengulangan,
                   _kandidat_tanggal)
    if frasa is None:
        fungsi_lain = (_kandidat_kamus,) + fungsi_lain
    for fungsi in fungsi_lain:
        hasil = fungsi(sandi, temuan)
        if hasil is not None:
            kandidat.append(hasil)
    pribadi = _kandidat_pribadi(sandi, info_pribadi, temuan)
    if pribadi is not None:
        kandidat.append(pribadi)

    log10_tebakan = min(kandidat)
    skor = _skor_dari_log10(log10_tebakan)

    saran = []
    jenis = {t.jenis for t in temuan}
    if len(sandi) < 12:
        saran.append("Perpanjang jadi minimal 12 karakter — panjang "
                     "mengalahkan kerumitan simbol.")
    if "kamus" in jenis:
        saran.append("Hindari satu kata umum; gabungkan beberapa kata "
                     "yang tidak berhubungan jadi frasa.")
    if jenis & {"urutan", "keyboard", "pengulangan"}:
        saran.append("Buang pola berurutan/berulang; pola seperti itu "
                     "dicoba penyerang dalam hitungan detik.")
    if jenis & {"tanggal", "tahun", "info_pribadi"}:
        saran.append("Jangan pakai tanggal, tahun, nama, atau kota yang "
                     "berkaitan denganmu.")
    if skor < 3:
        saran.append("Pertimbangkan pengelola kata sandi (password "
                     "manager) agar tiap akun punya kata sandi acak "
                     "yang berbeda.")
    if not saran:
        saran.append("Sudah kuat. Pastikan kata sandi ini unik untuk "
                     "akun ini saja dan aktifkan verifikasi dua langkah.")

    waktu = {}
    for nama, per_detik in SKENARIO.items():
        detik = (10 ** log10_tebakan) / per_detik if log10_tebakan < 300 \
            else float("inf")
        waktu[nama] = format_durasi(detik)

    return Hasil(
        skor=skor,
        label=LABEL_SKOR[skor],
        entropi_bit=log10_tebakan / math.log10(2),
        tebakan_log10=log10_tebakan,
        panjang=len(sandi),
        temuan=temuan,
        saran=saran,
        waktu_retak=waktu,
    )
