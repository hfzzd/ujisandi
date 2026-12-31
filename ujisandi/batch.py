"""Audit batch: banyak hash milik sendiri melawan satu wordlist.

Satu berkas daftar hash (satu per baris, boleh berlabel lewat tab:
``label<TAB>hash``) diaudit sekaligus. Kandidat kata sandi dibangkitkan
sekali lalu dicocokkan ke semua hash yang belum ketemu, jadi wordlist
tidak dibaca ulang per hash.

Keputusan desain yang disengaja:

- Baris yang rusak/tidak didukung (mis. bcrypt di tengah daftar) menjadi
  baris hasil berstatus ``galat``; ia tidak membatalkan seluruh batch.
- Hash yang sama hanya diaudit sekali; baris duplikatnya memakai hasil
  yang sama dan ditandai ``duplikat``. Untuk hash hex murni dan
  MySQL41 (``*`` + hex) kapital tidak membedakan hash, jadi kunci
  dedupnya dinormalisasi huruf kecil. Format berlabel (PBKDF2/scrypt)
  memuat base64 yang peka kapital, jadi kuncinya persis apa adanya.
- Kata dasar duplikat di wordlist hanya dicoba sekali (urutan pertama
  dipertahankan). Tukar-menukarnya: kata dasar unik disimpan di memori,
  jadi wordlist raksasa memakan RAM sebanding jumlah kata uniknya.
- ``maks_kandidat`` adalah batas TOTAL pemeriksaan kandidat x hash di
  seluruh batch, bukan per hash — supaya batch berisi N hash lambat
  (PBKDF2/scrypt) tidak diam-diam menjadi N kali batas. Baris yang
  belum selesai saat batas tercapai ditandai ``batas_tercapai``.
- Plaintext yang ketemu tidak masuk ``ke_dict`` kecuali diminta
  eksplisit; ekspor laporan tidak pernah memintanya.
"""

import re
import time
from dataclasses import dataclass, field

from .audit import MAKS_KANDIDAT_BAWAAN, buat_pemeriksa
from .mangling import AKHIRAN_BAWAAN, variasi


@dataclass
class BarisBatch:
    nomor: int                 # nomor baris di berkas masukan (1-based)
    label: str = ""
    hash_teks: str = ""        # internal; tidak diekspor apa adanya
    status: str = "belum"      # ditemukan|tidak-ditemukan|galat|batas
    algoritma: str = ""
    aturan: str = None
    kandidat: str = None       # internal; hanya bila diminta eksplisit
    jumlah_dicoba: int = 0
    batas_tercapai: bool = False
    duplikat: bool = False
    pesan: str = ""            # keterangan galat (tidak menggaungkan hash)
    catatan: list = field(default_factory=list)

    def ke_dict(self, tampilkan=False):
        hasil = {
            "nomor_baris": self.nomor,
            "label": self.label,
            "status": self.status,
            "algoritma": self.algoritma or None,
            "aturan": self.aturan,
            "jumlah_kandidat_dicoba": self.jumlah_dicoba,
            "batas_kandidat_tercapai": self.batas_tercapai,
            "duplikat": self.duplikat,
            "pesan": self.pesan or None,
            "catatan": list(self.catatan),
        }
        if tampilkan and self.status == "ditemukan":
            hasil["kata_sandi"] = self.kandidat
        return hasil


@dataclass
class HasilBatch:
    baris: list = field(default_factory=list)
    jumlah_kata: int = 0           # kata dasar unik yang diperiksa
    jumlah_pemeriksaan: int = 0    # total kandidat x hash yang dicoba
    maks_kandidat: int = MAKS_KANDIDAT_BAWAAN
    batas_tercapai: bool = False
    durasi_detik: float = 0.0

    @property
    def jumlah_ditemukan(self):
        return sum(1 for b in self.baris if b.status == "ditemukan")

    @property
    def jumlah_galat(self):
        return sum(1 for b in self.baris if b.status == "galat")

    def ke_dict(self, tampilkan=False):
        return {
            "jumlah_hash": len(self.baris),
            "jumlah_ditemukan": self.jumlah_ditemukan,
            "jumlah_galat": self.jumlah_galat,
            "jumlah_kata_dasar_unik": self.jumlah_kata,
            "jumlah_pemeriksaan": self.jumlah_pemeriksaan,
            "maks_kandidat_total": self.maks_kandidat,
            "batas_kandidat_tercapai": self.batas_tercapai,
            "durasi_detik": round(self.durasi_detik, 3),
            "hasil": [b.ke_dict(tampilkan=tampilkan) for b in self.baris],
        }


def parse_baris_batch(baris_baris):
    """Ubah baris-baris teks jadi BarisBatch.

    Format per baris: ``hash`` saja, atau ``label<TAB>hash``. Baris
    kosong dan komentar (diawali ``#`` TANPA tab) dilewati; baris
    ber-tab selalu di-parse sebagai label+hash, jadi label yang
    diawali ``#`` (mis. ``#akun1<TAB>hash``) tidak hilang diam-diam.
    BOM UTF-8 di
    awal baris pertama dibuang di sini juga, selain lewat encoding
    utf-8-sig saat berkas dibuka pemanggil.
    """
    hasil = []
    for nomor, mentah in enumerate(baris_baris, start=1):
        teks = mentah.rstrip("\r\n")
        if nomor == 1:
            teks = teks.lstrip("\ufeff")
        if not teks.strip():
            continue
        if "\t" not in teks and teks.lstrip().startswith("#"):
            continue  # komentar; baris ber-tab adalah label+hash
        if "\t" in teks:
            label, _, hash_teks = teks.partition("\t")
            label, hash_teks = label.strip(), hash_teks.strip()
        else:
            label, hash_teks = "", teks.strip()
        hasil.append(BarisBatch(nomor=nomor, label=label,
                                hash_teks=hash_teks))
    return hasil


_HEX_MURNI = re.compile(r"[0-9a-fA-F]+")
_MYSQL41 = re.compile(r"\*[0-9a-fA-F]+")


def _kunci_dedup(hash_teks):
    """Kunci dedup: hex/MySQL41 dinormalisasi huruf kecil (kapital
    tidak membedakan hashnya), format berlabel persis apa adanya
    karena base64 di dalamnya peka kapital."""
    if _HEX_MURNI.fullmatch(hash_teks) or _MYSQL41.fullmatch(hash_teks):
        return hash_teks.lower()
    return hash_teks


def audit_batch(baris, kata_dasar, pakai_mangling=True,
                akhiran=AKHIRAN_BAWAAN,
                maks_kandidat=MAKS_KANDIDAT_BAWAAN):
    """Audit semua BarisBatch melawan kata_dasar (+ mangling).

    ``maks_kandidat`` membatasi TOTAL pemeriksaan kandidat x hash.
    Mengembalikan HasilBatch; baris masukan diperbarui di tempat.
    """
    if maks_kandidat <= 0:
        raise ValueError("maks_kandidat harus lebih dari nol")
    if not baris:
        raise ValueError("daftar hash kosong; tidak ada yang diaudit")
    hasil = HasilBatch(baris=baris, maks_kandidat=maks_kandidat)
    mulai = time.monotonic()

    # Siapkan pemeriksa per hash unik; yang rusak jadi baris galat.
    unik = {}       # kunci dedup -> BarisBatch pertama
    pemeriksa = {}  # id(baris pertama) -> Pemeriksa
    aktif = []      # baris pertama yang masih menunggu ketemu
    for b in baris:
        kunci = _kunci_dedup(b.hash_teks)
        if kunci in unik:
            b.duplikat = True
            continue
        unik[kunci] = b
        try:
            p = buat_pemeriksa(b.hash_teks)
        except ValueError as exc:
            b.status = "galat"
            b.pesan = str(exc)
            continue
        b.algoritma = p.nama
        b.catatan = list(p.catatan)
        pemeriksa[id(b)] = p
        aktif.append(b)

    # Kata dasar unik, urutan pertama dipertahankan.
    kata_unik = []
    terlihat = set()
    for kata in kata_dasar:
        if kata and kata not in terlihat:
            terlihat.add(kata)
            kata_unik.append(kata)
    hasil.jumlah_kata = len(kata_unik)
    if not kata_unik:
        # Wordlist kosong bukan bukti hashnya kuat; menolak lebih
        # jujur daripada melaporkan "tidak ditemukan" 0 pemeriksaan.
        raise ValueError(
            "wordlist kosong; tidak ada kata dasar yang bisa dicoba, "
            "jadi hasil 'tidak ditemukan' akan menyesatkan")

    kandidat_terlihat = set()
    habis = False
    for kata in kata_unik:
        if not aktif or habis:
            break
        for kandidat, aturan in variasi(
                kata, akhiran=akhiran, pakai_mangling=pakai_mangling):
            if not aktif:
                break
            if kandidat in kandidat_terlihat:
                continue
            kandidat_terlihat.add(kandidat)
            masih = []
            for b in aktif:
                if hasil.jumlah_pemeriksaan >= maks_kandidat:
                    habis = True
                    hasil.batas_tercapai = True
                    b.batas_tercapai = True
                    masih.append(b)
                    continue
                hasil.jumlah_pemeriksaan += 1
                b.jumlah_dicoba += 1
                if pemeriksa[id(b)].cocok(kandidat):
                    b.status = "ditemukan"
                    b.aturan = aturan
                    b.kandidat = kandidat
                else:
                    masih.append(b)
            aktif = masih
            if habis:
                break

    for b in aktif:
        if b.status == "belum":
            b.status = "batas" if hasil.batas_tercapai else "tidak-ditemukan"
            if hasil.batas_tercapai:
                b.batas_tercapai = True
    # Baris duplikat mewarisi hasil baris pertamanya.
    for b in baris:
        if b.duplikat:
            sumber = unik[_kunci_dedup(b.hash_teks)]
            b.status = sumber.status
            b.algoritma = sumber.algoritma
            b.aturan = sumber.aturan
            b.kandidat = sumber.kandidat
            b.jumlah_dicoba = sumber.jumlah_dicoba
            b.batas_tercapai = sumber.batas_tercapai
            b.pesan = sumber.pesan
            b.catatan = list(sumber.catatan)
    hasil.durasi_detik = time.monotonic() - mulai
    return hasil
