"""Pengenalan format hash dari bentuknya saja (offline, tanpa jaringan).

Pengenalan hash pada dasarnya tebakan teredukasi: hash heksadesimal polos
tidak membawa label, jadi satu panjang bisa berarti beberapa algoritma
(32 hex bisa MD5, bisa juga NTLM). Karena itu hasil selalu berupa daftar
kandidat beserta tingkat keyakinan dan catatan ambiguitasnya, bukan satu
jawaban mutlak. Format berawalan khas ($2b$ bcrypt, $6$ sha512crypt,
$argon2id$, pbkdf2_sha256$ Django, dan sebagainya) jauh lebih pasti
karena awalannya memang dirancang untuk dikenali.

Masukan tidak pernah dicetak ulang oleh modul ini — terutama masukan yang
mengandung karakter kontrol/ANSI, yang bisa mengacaukan terminal bila
digaungkan mentah-mentah. Pesan galat selalu generik.
"""

import re
from dataclasses import dataclass, field

MAKS_PANJANG = 1024

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_B64 = r"[A-Za-z0-9+/=]+"
_B64_URL = r"[A-Za-z0-9+/=_-]+"
_CRYPT64 = r"[./0-9A-Za-z]"

# Panjang hex -> kandidat (nama, keterangan). Urutan = yang paling lazim
# ditemui untuk kata sandi lebih dulu.
_HEX_KANDIDAT = {
    16: (
        ("MySQL323", "hash kata sandi MySQL sangat lama (sebelum 4.1)"),
        ("MD5 terpotong / DES", "potongan hash lain juga bisa sepanjang ini"),
    ),
    32: (
        ("MD5", "128 bit; sangat umum, dan sudah tidak layak untuk kata sandi"),
        ("NTLM", "hash kata sandi Windows; bentuknya identik dengan MD5"),
        ("MD4", "pendahulu MD5, kini jarang ditemui"),
    ),
    40: (
        ("SHA-1", "160 bit; umum, terlalu cepat untuk kata sandi"),
        ("RIPEMD-160", "160 bit; dipakai antara lain di alamat Bitcoin lama"),
        ("MySQL41 tanpa tanda *",
         "SHA1(SHA1(kata sandi)) MySQL, bila tanda * di depannya hilang"),
    ),
    56: (
        ("SHA-224", "224 bit, keluarga SHA-2"),
        ("SHA3-224", "224 bit, keluarga SHA-3"),
    ),
    64: (
        ("SHA-256", "256 bit, keluarga SHA-2; sangat umum"),
        ("SHA3-256", "256 bit, keluarga SHA-3"),
        ("BLAKE2s-256", "256 bit, keluarga BLAKE2"),
    ),
    96: (
        ("SHA-384", "384 bit, keluarga SHA-2"),
        ("SHA3-384", "384 bit, keluarga SHA-3"),
    ),
    128: (
        ("SHA-512", "512 bit, keluarga SHA-2"),
        ("SHA3-512", "512 bit, keluarga SHA-3"),
        ("BLAKE2b-512", "512 bit, keluarga BLAKE2"),
    ),
}

# Catatan keamanan per keluarga hash kata sandi.
_CATATAN_CEPAT = (
    "Hash cepat tanpa salt seperti ini tidak layak menyimpan kata sandi: "
    "GPU modern mencoba miliaran tebakan per detik. Untuk kata sandi "
    "pakai argon2id, bcrypt, atau scrypt.")
_CATATAN_LAMBAT = (
    "Ini hash kata sandi yang memang dirancang lambat dan ber-salt — "
    "pilihan yang benar untuk menyimpan kata sandi, asal parameternya "
    "cukup kuat dan diperbarui berkala.")


@dataclass
class Kandidat:
    nama: str
    keyakinan: str          # "tinggi" | "sedang" | "rendah"
    keterangan: str

    def ke_dict(self):
        return {
            "nama": self.nama,
            "keyakinan": self.keyakinan,
            "keterangan": self.keterangan,
        }


@dataclass
class HasilHash:
    kandidat: list = field(default_factory=list)
    catatan: list = field(default_factory=list)

    @property
    def utama(self):
        return self.kandidat[0] if self.kandidat else None

    def ke_dict(self):
        return {
            "dikenali": bool(self.kandidat),
            "kandidat": [k.ke_dict() for k in self.kandidat],
            "catatan": list(self.catatan),
        }


def _periksa_masukan(teks):
    """Bersihkan dan validasi masukan; galat tidak pernah menggaungkannya."""
    if not isinstance(teks, str):
        raise ValueError("hash harus berupa teks")
    bersih = teks.strip()
    if not bersih:
        raise ValueError("hash kosong — tempel hash yang ingin dikenali")
    if len(bersih) > MAKS_PANJANG:
        raise ValueError(
            f"masukan melebihi {MAKS_PANJANG} karakter; itu bukan satu hash")
    if any(ord(c) < 32 or ord(c) == 127 for c in bersih):
        raise ValueError(
            "masukan mengandung karakter kontrol yang tidak wajar untuk "
            "sebuah hash; periksa lagi sumber salinannya")
    if any(c.isspace() for c in bersih):
        raise ValueError(
            "masukan mengandung spasi di tengah; satu hash tidak pernah "
            "mengandung spasi — mungkin ada teks lain ikut tersalin")
    return bersih


def _hasil(nama, keterangan, catatan=(), keyakinan="tinggi"):
    return HasilHash(
        kandidat=[Kandidat(nama, keyakinan, keterangan)],
        catatan=list(catatan))


def _kenali_bcrypt(teks):
    cocok = re.fullmatch(
        r"\$2([aby])\$(\d{2})\$" + _CRYPT64 + r"{53}", teks)
    if not cocok:
        raise ValueError(
            "mirip bcrypt ($2a$/$2b$/$2y$) tetapi bentuknya tidak lengkap; "
            "bcrypt utuh panjangnya 60 karakter")
    biaya = int(cocok.group(2))
    if not 4 <= biaya <= 31:
        raise ValueError(
            "mirip bcrypt, tetapi faktor biayanya di luar rentang 04-31")
    catatan = [_CATATAN_LAMBAT]
    if biaya < 10:
        catatan.append(
            f"Faktor biaya {biaya} tergolong rendah untuk standar "
            "sekarang; pertimbangkan 12 atau lebih.")
    return _hasil(
        f"bcrypt ($2{cocok.group(1)}$)",
        f"hash kata sandi bcrypt, faktor biaya {biaya} "
        f"(2^{biaya} putaran), salt dan hash dalam satu string",
        catatan)


def _kenali_argon2(teks):
    cocok = re.fullmatch(
        r"\$argon2(i|id|d)\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$"
        + _B64_URL + r"\$" + _B64_URL, teks)
    if not cocok:
        raise ValueError(
            "mirip argon2, tetapi bentuknya tidak lengkap; formatnya "
            "$argon2id$v=19$m=<memori>,t=<putaran>,p=<paralel>$salt$hash")
    varian, versi, memori, putaran, paralel = cocok.groups()
    if int(memori) <= 0 or int(putaran) <= 0 or int(paralel) <= 0:
        raise ValueError("parameter argon2 harus lebih besar dari nol")
    catatan = [_CATATAN_LAMBAT]
    if varian == "i":
        catatan.append(
            "Varian argon2i; untuk kata sandi, argon2id adalah "
            "rekomendasi utama saat ini.")
    return _hasil(
        f"argon2{varian}",
        f"hash kata sandi argon2{varian} versi {versi}, memori "
        f"{memori} KiB, {putaran} putaran, paralelisme {paralel}",
        catatan)


def _kenali_scrypt(teks):
    # Format PHC: $scrypt$ln=<log2 N>,r=<r>,p=<p>$salt$hash
    cocok = re.fullmatch(
        r"\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$" + _B64_URL + r"\$"
        + _B64_URL, teks)
    if cocok:
        ln, r, p = (int(g) for g in cocok.groups())
        if ln <= 0 or r <= 0 or p <= 0:
            raise ValueError("parameter scrypt harus lebih besar dari nol")
        return _hasil(
            "scrypt",
            f"hash kata sandi scrypt format PHC, N=2^{ln}, r={r}, p={p}",
            [_CATATAN_LAMBAT])
    # Format Werkzeug: scrypt:<N>:<r>:<p>$salt$hash-hex
    cocok = re.fullmatch(r"scrypt:(\d+):(\d+):(\d+)\$[^$]+\$[0-9a-fA-F]+",
                         teks)
    if cocok:
        n, r, p = (int(g) for g in cocok.groups())
        if n <= 0 or r <= 0 or p <= 0:
            raise ValueError("parameter scrypt harus lebih besar dari nol")
        return _hasil(
            "scrypt",
            f"hash kata sandi scrypt format Werkzeug, N={n}, r={r}, p={p}",
            [_CATATAN_LAMBAT])
    # Format crypt: $7$... (scrypt ala crypt(3), panjang bervariasi)
    if re.fullmatch(r"\$7\$" + _CRYPT64 + r"+", teks):
        return _hasil(
            "scrypt ($7$)",
            "hash kata sandi scrypt format crypt(3)",
            [_CATATAN_LAMBAT])
    raise ValueError(
        "mirip scrypt, tetapi bentuknya tidak lengkap; format yang "
        "dikenali: $scrypt$ln=...,r=...,p=...$salt$hash atau "
        "scrypt:N:r:p$salt$hash")


def _kenali_crypt(teks):
    # $6$ sha512crypt, $5$ sha256crypt, $1$ md5crypt, $apr1$ Apache MD5.
    pola = (
        ("6", "sha512crypt ($6$)", 16, 86,
         "hash kata sandi Unix sha512crypt (keluarga crypt(3))"),
        ("5", "sha256crypt ($5$)", 16, 43,
         "hash kata sandi Unix sha256crypt (keluarga crypt(3))"),
        ("1", "md5crypt ($1$)", 8, 22,
         "hash kata sandi Unix md5crypt lama; sudah terlalu cepat "
         "untuk standar sekarang"),
        ("apr1", "Apache MD5 ($apr1$)", 8, 22,
         "hash kata sandi Apache htpasswd berbasis MD5; sudah usang"),
    )
    for awalan, nama, maks_salt, panjang_hash, keterangan in pola:
        if not teks.startswith(f"${awalan}$"):
            continue
        cocok = re.fullmatch(
            r"\$" + awalan + r"\$(?:rounds=(\d+)\$)?(" + _CRYPT64
            + r"{1," + str(maks_salt) + r"})\$(" + _CRYPT64
            + r"{" + str(panjang_hash) + r"})", teks)
        if not cocok:
            raise ValueError(
                f"mirip {nama}, tetapi bentuknya tidak lengkap; "
                f"formatnya ${awalan}$salt$hash dengan hash "
                f"{panjang_hash} karakter")
        catatan = []
        if awalan in ("6", "5"):
            catatan.append(
                "Ber-salt dan berputaran banyak, tetapi untuk sistem "
                "baru argon2id/bcrypt/scrypt lebih dianjurkan.")
            if cocok.group(1):
                catatan.append(
                    f"Putaran eksplisit: {cocok.group(1)}.")
        else:
            catatan.append(_CATATAN_CEPAT)
        return _hasil(nama, keterangan, catatan)
    return None


def _kenali_pbkdf2(teks):
    # Format Django: pbkdf2_sha256$<iterasi>$<salt>$<base64>
    cocok = re.fullmatch(
        r"pbkdf2_(sha256|sha1|sha512)\$(\d+)\$[^$]+\$" + _B64, teks)
    if cocok:
        algoritma, iterasi = cocok.groups()
        if int(iterasi) <= 0:
            raise ValueError("jumlah iterasi PBKDF2 harus lebih dari nol")
        catatan = [
            "PBKDF2 ber-salt; kekuatannya bergantung penuh pada jumlah "
            "iterasi — naikkan mengikuti rekomendasi terbaru kerangka "
            "yang kamu pakai."]
        if algoritma == "sha1":
            catatan.append(
                "Varian SHA-1 adalah format Django lama; migrasi ke "
                "pbkdf2_sha256 atau argon2id bila memungkinkan.")
        return _hasil(
            f"PBKDF2-HMAC-{algoritma.upper()} (format Django)",
            f"hash kata sandi Django, {iterasi} iterasi, salt dan hash "
            "base64 dalam satu string",
            catatan)
    # Format passlib: $pbkdf2-sha256$<iterasi>$<salt>$<hash>
    cocok = re.fullmatch(
        r"\$pbkdf2-(sha256|sha512|sha1)\$(\d+)\$" + _B64_URL + r"\$"
        + _B64_URL, teks)
    if cocok:
        algoritma, iterasi = cocok.groups()
        if int(iterasi) <= 0:
            raise ValueError("jumlah iterasi PBKDF2 harus lebih dari nol")
        return _hasil(
            f"PBKDF2-HMAC-{algoritma.upper()} (format passlib)",
            f"hash kata sandi PBKDF2, {iterasi} iterasi",
            ["PBKDF2 ber-salt; kekuatannya bergantung penuh pada "
             "jumlah iterasi."])
    if teks.startswith(("pbkdf2", "$pbkdf2")):
        raise ValueError(
            "mirip PBKDF2, tetapi bentuknya tidak lengkap; format "
            "Django: pbkdf2_sha256$<iterasi>$<salt>$<hash base64>")
    return None


def _kenali_hex(teks):
    if teks.startswith("*") and _HEX.fullmatch(teks[1:]):
        if len(teks) == 41:
            return _hasil(
                "MySQL41",
                "hash kata sandi MySQL 4.1+ (SHA1(SHA1(kata sandi))), "
                "ditandai tanda * di depan 40 hex",
                [_CATATAN_CEPAT])
        raise ValueError(
            "diawali tanda * seperti MySQL41, tetapi panjang hex-nya "
            "bukan 40")
    if not _HEX.fullmatch(teks):
        return None
    pilihan = _HEX_KANDIDAT.get(len(teks))
    if pilihan is None:
        raise ValueError(
            f"teks heksadesimal {len(teks)} karakter tidak cocok dengan "
            "panjang hash yang dikenal (16, 32, 40, 56, 64, 96, atau 128)")
    kandidat = []
    for i, (nama, keterangan) in enumerate(pilihan):
        kandidat.append(Kandidat(
            nama, "sedang" if i == 0 else "rendah", keterangan))
    catatan = [
        "Hash heksadesimal polos tidak membawa label algoritma, jadi "
        "daftar ini adalah kemungkinan dari panjangnya saja — konteks "
        "asal hash (sistem apa, dari berkas apa) yang menentukan.",
        _CATATAN_CEPAT,
    ]
    if teks != teks.lower():
        catatan.append(
            "Huruf hex-nya tidak semuanya kecil; sebagian sistem "
            "(mis. NTLM) lazim menulisnya huruf besar.")
    return HasilHash(kandidat=kandidat, catatan=catatan)


def kenali_hash(teks):
    """Kenali format satu hash. Melempar ValueError bila tidak dikenali.

    Nilai kembali: HasilHash berisi daftar Kandidat (paling mungkin lebih
    dulu) dan catatan. Masukan tidak pernah disertakan dalam hasil.
    """
    bersih = _periksa_masukan(teks)

    if re.match(r"\$2[aby]\$", bersih):
        return _kenali_bcrypt(bersih)
    if bersih.startswith("$argon2"):
        return _kenali_argon2(bersih)
    if bersih.startswith(("$scrypt$", "scrypt:", "$7$")):
        return _kenali_scrypt(bersih)
    hasil = _kenali_crypt(bersih)
    if hasil is not None:
        return hasil
    hasil = _kenali_pbkdf2(bersih)
    if hasil is not None:
        return hasil
    hasil = _kenali_hex(bersih)
    if hasil is not None:
        return hasil
    raise ValueError(
        "format hash tidak dikenali; yang didukung: hex MD5/SHA-1/"
        "SHA-224/SHA-256/SHA-384/SHA-512 (beserta ambiguitasnya), "
        "bcrypt, argon2, scrypt, sha512crypt/sha256crypt/md5crypt, "
        "PBKDF2 format Django, dan MySQL41")
