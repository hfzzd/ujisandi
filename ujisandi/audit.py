"""Audit satu hash milik sendiri melawan wordlist + aturan mangling.

Tujuannya defensif: memeriksa apakah kata sandi di balik hash yang kamu
miliki (mis. dari basis data lama timmu) mudah ditebak dari kata umum dan
variasinya — sebelum penyerang yang membuktikannya. Semua perhitungan
lokal, hanya pustaka standar, tanpa jaringan.

Format yang bisa diverifikasi dengan pustaka standar saja:

- hex tanpa salt: MD5, SHA-1, SHA-224/256/384/512 (bawaan dari panjang),
  plus SHA3 dan BLAKE2 bila algoritmanya disebut eksplisit;
- MySQL41 (``*`` + 40 hex);
- PBKDF2 format Django dan passlib;
- scrypt format Werkzeug dan PHC.

bcrypt dan argon2 tidak ada di pustaka standar Python, jadi hash itu
ditolak dengan penjelasan jujur, bukan diam-diam dianggap tidak ketemu.
Hash hex polos ambigu (32 hex bisa MD5 bisa NTLM): bawaan memakai yang
paling lazim dan catatannya menyebut ambiguitas itu; ``--algoritma``
memilih secara eksplisit.

Plaintext yang ketemu tidak pernah masuk keluaran kecuali pemanggil
meminta eksplisit (``tampilkan=True`` pada ``ke_dict``) — laporan audit
cukup menyebut aturan mangling yang berhasil.
"""

import base64
import hashlib
import hmac
import re
import time
from dataclasses import dataclass, field

from .hashid import _periksa_masukan
from .mangling import AKHIRAN_BAWAAN, variasi

MAKS_KANDIDAT_BAWAAN = 5_000_000

# Batas pengerasan: hash target adalah masukan tak tepercaya (bisa saja
# ditempel dari sumber asing), jadi parameter mahalnya tidak boleh
# membuat audit ini menggantung atau menghabiskan RAM mesin sendiri.
# Iterasi PBKDF2 10 juta sudah jauh di atas rekomendasi modern
# (~600 ribu untuk SHA-256); di atas itu satu kandidat saja memakan
# waktu sangat lama.
MAKS_ITERASI_PBKDF2 = 10_000_000
# scrypt: memori per tebakan ~128*r*N byte dan kerja totalnya sebanding
# 128*r*N*p. Batasi keduanya, plus p itu sendiri (nilai lazim 1-8).
MAKS_MEMORI_SCRYPT = 1 << 30          # 1 GiB per tebakan
MAKS_KERJA_SCRYPT = 16 << 30          # 128*r*N*p maksimum
MAKS_P_SCRYPT = 1024
# Target PBKDF2/scrypt di bawah 16 byte (128 bit) hampir pasti hash
# terpotong/rusak; mencocokkannya menghasilkan "temuan" palsu karena
# ruang digestnya terlalu kecil untuk membuktikan apa pun.
MIN_PANJANG_TARGET = 16

# Panjang hex -> algoritma bawaan (yang paling lazim untuk kata sandi).
_HEX_BAWAAN = {
    32: "md5", 40: "sha1", 56: "sha224", 64: "sha256",
    96: "sha384", 128: "sha512",
}
# Algoritma hex yang boleh dipilih eksplisit -> panjang hex yang sah.
_HEX_PILIHAN = {
    "md5": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96,
    "sha512": 128, "sha3-224": 56, "sha3-256": 64, "sha3-384": 96,
    "sha3-512": 128, "blake2s": 64, "blake2b": 128,
}
_HEX = re.compile(r"^[0-9a-fA-F]+$")


class FormatTidakDidukung(ValueError):
    """Hash dikenali bentuknya, tetapi tidak bisa diverifikasi di sini."""


@dataclass
class Pemeriksa:
    """Satu hash target yang siap dicocokkan dengan kandidat kata sandi."""

    nama: str
    catatan: list = field(default_factory=list)
    _digest_target: bytes = b""
    _hitung: object = None  # callable(bytes) -> bytes digest kandidat

    def cocok(self, kandidat):
        digest = self._hitung(kandidat.encode("utf-8", "surrogatepass"))
        return hmac.compare_digest(digest, self._digest_target)


def _pemeriksa_hex(teks, algoritma):
    if algoritma is not None:
        nama = algoritma.lower().replace("_", "-")
        if nama not in _HEX_PILIHAN:
            pilihan = ", ".join(sorted(_HEX_PILIHAN))
            raise ValueError(
                f"algoritma tidak dikenal; pilihan hex: {pilihan}")
        if len(teks) != _HEX_PILIHAN[nama]:
            raise ValueError(
                f"hash {nama} harus {_HEX_PILIHAN[nama]} karakter hex, "
                f"masukan ini {len(teks)} karakter")
    else:
        nama = _HEX_BAWAAN.get(len(teks))
        if nama is None:
            raise ValueError(
                f"teks heksadesimal {len(teks)} karakter tidak cocok "
                "dengan panjang hash yang dikenal")
    catatan = []
    if algoritma is None and len(teks) == 32:
        catatan.append(
            "32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM "
            "dan MD4, yang tidak diaudit di sini.")
    elif algoritma is None:
        catatan.append(
            f"{len(teks)} hex diasumsikan {nama.upper()}; keluarga hash "
            "lain (SHA3/BLAKE2) bisa sepanjang ini juga — sebut "
            "--algoritma bila asal hashnya diketahui.")
    catatan.append(
        "Hash cepat tanpa salt: satu wordlist besar selesai dalam "
        "sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan "
        "berarti aman.")
    return Pemeriksa(
        nama=nama.upper(),
        catatan=catatan,
        _digest_target=bytes.fromhex(teks),
        _hitung=lambda data, n=nama: hashlib.new(n, data).digest())


def _pemeriksa_mysql41(teks):
    if len(teks) != 41 or not _HEX.fullmatch(teks[1:]):
        raise ValueError(
            "diawali tanda * seperti MySQL41, tetapi bukan 40 hex sesudahnya")
    return Pemeriksa(
        nama="MySQL41",
        catatan=["SHA1(SHA1(kata sandi)) tanpa salt — sama cepatnya "
                 "dengan hash hex polos untuk penyerang."],
        _digest_target=bytes.fromhex(teks[1:]),
        _hitung=lambda data: hashlib.sha1(
            hashlib.sha1(data).digest()).digest())


def _b64_standar(teks):
    return base64.b64decode(teks, validate=True)


def _b64_tanpa_padding(teks):
    return base64.b64decode(teks + "=" * (-len(teks) % 4), validate=True)


def _b64_passlib(teks):
    # Adapted base64 passlib: '.' menggantikan '+', tanpa padding.
    return _b64_tanpa_padding(teks.replace(".", "+"))


def _pemeriksa_pbkdf2(teks):
    cocok = re.fullmatch(
        r"pbkdf2_(sha256|sha1|sha512)\$(\d+)\$([^$]+)\$([A-Za-z0-9+/=]+)",
        teks)
    if cocok:
        algoritma, iterasi, salt, hash_b64 = cocok.groups()
        salt_bytes = salt.encode("utf-8")
        dekode = _b64_standar
        format_nama = "Django"
    else:
        cocok = re.fullmatch(
            r"\$pbkdf2-(sha256|sha512|sha1)\$(\d+)\$"
            r"([A-Za-z0-9+/=_.-]+)\$([A-Za-z0-9+/=_.-]+)", teks)
        if not cocok:
            raise ValueError(
                "mirip PBKDF2, tetapi bentuknya tidak lengkap; format "
                "Django: pbkdf2_sha256$<iterasi>$<salt>$<hash base64>")
        algoritma, iterasi, salt, hash_b64 = cocok.groups()
        try:
            salt_bytes = _b64_passlib(salt)
        except ValueError:
            raise ValueError("salt PBKDF2 format passlib tidak valid")
        dekode = _b64_passlib
        format_nama = "passlib"
    # Cek panjang digit dulu: int() atas ribuan digit pun mahal, dan
    # nilai sebesar itu pasti melewati batas di bawah.
    if len(iterasi) > 8:
        raise FormatTidakDidukung(
            "iterasi PBKDF2 jauh di atas batas audit di sini "
            f"({MAKS_ITERASI_PBKDF2:,}); satu kandidat saja akan "
            "menggantung audit — itu sendiri tanda parameternya kuat")
    iterasi = int(iterasi)
    if iterasi <= 0:
        raise ValueError("jumlah iterasi PBKDF2 harus lebih dari nol")
    if iterasi > MAKS_ITERASI_PBKDF2:
        raise FormatTidakDidukung(
            f"iterasi PBKDF2 {iterasi:,} di atas batas audit di sini "
            f"({MAKS_ITERASI_PBKDF2:,}); satu kandidat saja akan "
            "menggantung audit — itu sendiri tanda parameternya kuat")
    try:
        target = dekode(hash_b64)
    except ValueError:
        raise ValueError("bagian hash PBKDF2 bukan base64 yang valid")
    if len(target) < MIN_PANJANG_TARGET:
        raise ValueError(
            f"target PBKDF2 hanya {len(target)} byte; hash utuh "
            f"minimal {MIN_PANJANG_TARGET} byte, jadi ini hash "
            "terpotong/tidak valid dan tidak diaudit (target sekecil "
            "itu menghasilkan temuan palsu)")
    catatan = []
    if iterasi < 100_000:
        catatan.append(
            f"Iterasi PBKDF2 hanya {iterasi:,}; rekomendasi modern jauh "
            "di atas itu, jadi audit wordlist berjalan cepat.")
    return Pemeriksa(
        nama=f"PBKDF2-HMAC-{algoritma.upper()} ({format_nama})",
        catatan=catatan,
        _digest_target=target,
        _hitung=lambda data: hashlib.pbkdf2_hmac(
            algoritma, data, salt_bytes, iterasi, dklen=len(target)))


def _pemeriksa_scrypt(teks):
    cocok = re.fullmatch(r"scrypt:(\d+):(\d+):(\d+)\$([^$]+)\$([0-9a-fA-F]+)",
                         teks)
    if cocok:
        # Digit berlebihan pasti melewati batas di bawah; tolak sebelum
        # int() raksasa / perkalian parameter yang tidak masuk akal.
        if any(len(g) > 10 for g in cocok.groups()[:3]):
            raise FormatTidakDidukung(
                "parameter scrypt terlalu besar untuk diaudit di sini "
                "— itu sendiri tanda parameternya kuat")
        n, r, p = (int(g) for g in cocok.groups()[:3])
        salt_bytes = cocok.group(4).encode("utf-8")
        if len(cocok.group(5)) % 2:
            raise ValueError(
                "target scrypt hex ganjil; hash hex utuh selalu genap")
        target = bytes.fromhex(cocok.group(5))
        format_nama = "Werkzeug"
    else:
        cocok = re.fullmatch(
            r"\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$"
            r"([A-Za-z0-9+/=_-]+)\$([A-Za-z0-9+/=_-]+)", teks)
        if not cocok:
            raise ValueError(
                "mirip scrypt, tetapi bentuknya tidak lengkap; format "
                "yang diaudit: scrypt:N:r:p$salt$hash-hex (Werkzeug) "
                "atau $scrypt$ln=...,r=...,p=...$salt$hash (PHC)")
        if any(len(g) > 10 for g in cocok.groups()[:3]):
            raise FormatTidakDidukung(
                "parameter scrypt terlalu besar untuk diaudit di sini "
                "— itu sendiri tanda parameternya kuat")
        ln, r, p = (int(g) for g in cocok.groups()[:3])
        # Batasi ln SEBELUM 2**ln: ln raksasa membuat bilangan raksasa.
        # ln=23 dengan r=8 saja sudah ~1 GiB memori per tebakan.
        if ln > 30:
            raise FormatTidakDidukung(
                "parameter scrypt terlalu besar untuk diaudit di sini "
                f"(N=2^{ln}) — itu sendiri tanda parameternya kuat")
        n = 2 ** ln
        try:
            salt_bytes = _b64_tanpa_padding(cocok.group(4))
            target = _b64_tanpa_padding(cocok.group(5))
        except ValueError:
            raise ValueError("salt/hash scrypt format PHC tidak valid")
        format_nama = "PHC"
    if n <= 1 or n & (n - 1) or r <= 0 or p <= 0:
        raise ValueError("parameter scrypt tidak valid (N harus pangkat 2)")
    if len(target) < MIN_PANJANG_TARGET:
        raise ValueError(
            f"target scrypt hanya {len(target)} byte; hash utuh "
            f"minimal {MIN_PANJANG_TARGET} byte, jadi ini hash "
            "terpotong/tidak valid dan tidak diaudit (target sekecil "
            "itu menghasilkan temuan palsu)")
    # Perkiraan memori scrypt ~128*r*N byte; tolak parameter yang akan
    # membuat audit ini menghabiskan RAM mesin sendiri. Kerja totalnya
    # sebanding 128*r*N*p, jadi p besar juga harus dibatasi walau
    # memorinya kecil.
    perkiraan_memori = 128 * r * n
    if perkiraan_memori > MAKS_MEMORI_SCRYPT:
        raise FormatTidakDidukung(
            "parameter scrypt terlalu besar untuk diaudit di sini "
            f"(perkiraan memori {perkiraan_memori // (1 << 20)} MiB per "
            "tebakan) — itu sendiri tanda parameternya kuat")
    if p > MAKS_P_SCRYPT or perkiraan_memori * p > MAKS_KERJA_SCRYPT:
        raise FormatTidakDidukung(
            "parameter scrypt terlalu berat untuk diaudit di sini "
            f"(p={p:,}; kerja total sebanding 128*r*N*p) — satu "
            "kandidat saja akan menggantung audit, itu sendiri tanda "
            "parameternya kuat")
    maks_memori = perkiraan_memori + 128 * r * p + (1 << 20)
    return Pemeriksa(
        nama=f"scrypt ({format_nama}, N={n}, r={r}, p={p})",
        catatan=["scrypt memang dirancang lambat dan boros memori; "
                 "audit wordlist besar akan memakan waktu lama."],
        _digest_target=target,
        _hitung=lambda data: hashlib.scrypt(
            data, salt=salt_bytes, n=n, r=r, p=p,
            dklen=len(target), maxmem=maks_memori))


def buat_pemeriksa(hash_teks, algoritma=None):
    """Ubah satu string hash jadi Pemeriksa; ValueError bila tidak bisa."""
    teks = _periksa_masukan(hash_teks)
    if re.match(r"\$2[aby]\$", teks):
        raise FormatTidakDidukung(
            "hash bcrypt tidak bisa diaudit dengan pustaka standar "
            "Python saja (tidak ada bcrypt di stdlib) — gunakan "
            "kenali-hash untuk memeriksa parameternya, atau alat "
            "khusus seperti John/Hashcat untuk audit wordlist")
    if teks.startswith("$argon2"):
        raise FormatTidakDidukung(
            "hash argon2 tidak bisa diaudit dengan pustaka standar "
            "Python saja (tidak ada argon2 di stdlib) — gunakan "
            "kenali-hash untuk memeriksa parameternya, atau alat "
            "khusus seperti John/Hashcat untuk audit wordlist")
    if teks.startswith(("$1$", "$5$", "$6$", "$apr1$", "$7$")):
        raise FormatTidakDidukung(
            "hash crypt Unix ($1$/$5$/$6$/$7$) tidak diaudit di sini; "
            "gunakan kenali-hash untuk mengenalinya")
    if _HEX.fullmatch(teks):
        return _pemeriksa_hex(teks, algoritma)
    if algoritma is not None:
        # Format berlabel sudah menyebut algoritmanya sendiri; pilihan
        # eksplisit yang bertentangan tidak boleh diam-diam diabaikan.
        raise ValueError(
            "--algoritma hanya untuk hash hex polos; format berlabel "
            "(MySQL41/PBKDF2/scrypt) sudah menentukan algoritmanya")
    if teks.startswith("*"):
        return _pemeriksa_mysql41(teks)
    if teks.startswith(("pbkdf2", "$pbkdf2")):
        return _pemeriksa_pbkdf2(teks)
    if teks.startswith(("scrypt:", "$scrypt$")):
        return _pemeriksa_scrypt(teks)
    raise ValueError(
        "format hash tidak dikenali untuk audit; yang didukung: hex "
        "MD5/SHA, MySQL41, PBKDF2 (Django/passlib), scrypt "
        "(Werkzeug/PHC). Jalankan kenali-hash untuk mengenalinya dulu.")


@dataclass
class HasilAudit:
    algoritma: str
    ditemukan: bool = False
    aturan: str = None          # aturan mangling yang berhasil
    kata_dasar: str = None      # internal; tidak masuk keluaran bawaan
    kandidat: str = None        # internal; hanya bila diminta eksplisit
    jumlah_kata: int = 0
    jumlah_dicoba: int = 0
    batas_tercapai: bool = False
    catatan: list = field(default_factory=list)
    durasi_detik: float = 0.0

    def ke_dict(self, tampilkan=False):
        hasil = {
            "algoritma": self.algoritma,
            "ditemukan": self.ditemukan,
            "aturan": self.aturan,
            "jumlah_kata_dasar": self.jumlah_kata,
            "jumlah_kandidat_dicoba": self.jumlah_dicoba,
            "batas_kandidat_tercapai": self.batas_tercapai,
            "durasi_detik": round(self.durasi_detik, 3),
            "catatan": list(self.catatan),
        }
        if tampilkan and self.ditemukan:
            hasil["kata_sandi"] = self.kandidat
        return hasil


def audit_hash(hash_teks, kata_dasar, algoritma=None, pakai_mangling=True,
               akhiran=AKHIRAN_BAWAAN, maks_kandidat=MAKS_KANDIDAT_BAWAAN):
    """Coba setiap kata dasar (+ variasi mangling) melawan satu hash.

    ``kata_dasar`` adalah iterable teks (mis. baris wordlist yang sudah
    dibersihkan pemanggil); ia dikonsumsi secara streaming dan audit
    berhenti begitu ketemu atau ``maks_kandidat`` tercapai.
    """
    if maks_kandidat <= 0:
        raise ValueError("maks_kandidat harus lebih dari nol")
    pemeriksa = buat_pemeriksa(hash_teks, algoritma=algoritma)
    hasil = HasilAudit(algoritma=pemeriksa.nama,
                       catatan=list(pemeriksa.catatan))
    mulai = time.monotonic()
    for kata in kata_dasar:
        if not kata:
            continue
        hasil.jumlah_kata += 1
        for kandidat, aturan in variasi(
                kata, akhiran=akhiran, pakai_mangling=pakai_mangling):
            if hasil.jumlah_dicoba >= maks_kandidat:
                hasil.batas_tercapai = True
                hasil.durasi_detik = time.monotonic() - mulai
                return hasil
            hasil.jumlah_dicoba += 1
            if pemeriksa.cocok(kandidat):
                hasil.ditemukan = True
                hasil.aturan = aturan
                hasil.kata_dasar = kata
                hasil.kandidat = kandidat
                hasil.durasi_detik = time.monotonic() - mulai
                return hasil
    hasil.durasi_detik = time.monotonic() - mulai
    if hasil.jumlah_kata == 0:
        # Sama seperti batch: wordlist kosong bukan bukti hash kuat.
        raise ValueError(
            "wordlist kosong; tidak ada kata dasar yang bisa dicoba, "
            "jadi hasil 'tidak ditemukan' akan menyesatkan")
    return hasil
