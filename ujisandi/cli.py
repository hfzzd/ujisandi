"""Antarmuka baris perintah UjiSandi.

Kata sandi dibaca lewat prompt tersembunyi secara bawaan. Opsi --stdin
tersedia untuk skrip/pipa; kata sandi tidak pernah diterima sebagai
argumen baris perintah (tercatat di riwayat shell dan daftar proses)
dan tidak pernah dicetak kembali.
"""

import argparse
import datetime
import getpass
import json
import sys

from . import __version__
from .audit import MAKS_KANDIDAT_BAWAAN, audit_hash
from .hashid import kenali_hash
from .kamus import KATA_UMUM
from .kekuatan import nilai
from .mangling import AKHIRAN_BAWAAN, akhiran_tahun

PERINGATAN_ETIKA = (
    "Peringatan: hanya audit hash milikmu sendiri (atau yang kamu "
    "punya izin tertulis untuk mengujinya).")

LABEL_SKENARIO = {
    "online_dibatasi": "Online, dibatasi rate-limit",
    "online_tanpa_batas": "Online, tanpa rate-limit",
    "offline_hash_lambat": "Offline, hash lambat (bcrypt/argon2)",
    "offline_hash_cepat": "Offline, hash cepat (MD5/SHA-1)",
}


def _tampil_hasil(hasil):
    baris = [
        f"Skor: {hasil.skor}/4 — {hasil.label}",
        f"Entropi efektif: {hasil.entropi_bit:.1f} bit "
        f"(panjang {hasil.panjang} karakter)",
        "",
        "Perkiraan waktu retak:",
    ]
    for kunci, label in LABEL_SKENARIO.items():
        baris.append(f"  {label}: {hasil.waktu_retak[kunci]}")
    if hasil.temuan:
        baris += ["", "Pola yang terdeteksi:"]
        baris += [f"  - {t.keterangan}" for t in hasil.temuan]
    baris += ["", "Saran:"]
    baris += [f"  - {s}" for s in hasil.saran]
    return "\n".join(baris)


def _perintah_nilai(args):
    if args.stdin:
        sandi = sys.stdin.readline().rstrip("\n").rstrip("\r")
    else:
        try:
            sandi = getpass.getpass("Kata sandi yang dinilai (tersembunyi): ")
        except (EOFError, KeyboardInterrupt):
            print("\nDibatalkan.", file=sys.stderr)
            return 2
    info = []
    if args.info_pribadi:
        info = [t.strip() for t in args.info_pribadi.split(",") if t.strip()]
    try:
        hasil = nilai(sandi, info_pribadi=info)
    except ValueError as exc:
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    finally:
        sandi = None
    if args.json:
        print(json.dumps(hasil.ke_dict(), ensure_ascii=False, indent=2))
    else:
        print(_tampil_hasil(hasil))
    return 0 if hasil.skor >= 3 else 1


def _tampil_hash(hasil):
    baris = ["Format yang paling mungkin:"]
    for i, kandidat in enumerate(hasil.kandidat):
        penanda = ">" if i == 0 else "-"
        baris.append(
            f"  {penanda} {kandidat.nama} "
            f"(keyakinan {kandidat.keyakinan}) — {kandidat.keterangan}")
    if hasil.catatan:
        baris += ["", "Catatan:"]
        baris += [f"  - {c}" for c in hasil.catatan]
    return "\n".join(baris)


def _perintah_kenali_hash(args):
    teks = args.hash
    if teks == "-":
        teks = sys.stdin.read()
    try:
        hasil = kenali_hash(teks)
    except ValueError as exc:
        # Pesan galat dari hashid tidak pernah menggaungkan masukan,
        # jadi aman dicetak apa adanya (termasuk untuk masukan ber-ANSI).
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(hasil.ke_dict(), ensure_ascii=False, indent=2))
    else:
        print(_tampil_hash(hasil))
    return 0


def _akhiran_dari_args(args):
    """Akhiran mangling: bawaan + tahun (7 tahun terakhir / --tahun)."""
    if args.tahun:
        bagian = args.tahun.split("-")
        if (len(bagian) != 2
                or not all(len(b) == 4 and b.isdigit() for b in bagian)):
            raise ValueError(
                "format --tahun harus AWAL-AKHIR, mis. 2020-2026")
        tahun = akhiran_tahun(int(bagian[0]), int(bagian[1]))
    else:
        tahun_ini = datetime.date.today().year
        tahun = akhiran_tahun(tahun_ini - 6, tahun_ini)
    return AKHIRAN_BAWAAN + tahun


def _kata_dari_wordlist(berkas):
    """Baris wordlist apa adanya: hanya \\r\\n di ujung yang dibuang.

    Spasi di dalam (dan di tepi) baris dipertahankan karena frasa kata
    sandi memang mengandung spasi; baris kosong dilewati.
    """
    for baris in berkas:
        if baris.endswith("\r\n"):
            kata = baris[:-2]
        elif baris.endswith(("\n", "\r")):
            kata = baris[:-1]
        else:
            kata = baris
        if kata:
            yield kata


def _tampil_audit(hasil, tampilkan):
    baris = [f"Algoritma: {hasil.algoritma}"]
    if hasil.ditemukan:
        baris.append(
            "Hasil: DITEMUKAN — kata sandi ini lemah, ganti segera.")
        baris.append(f"Aturan mangling: {hasil.aturan}")
        if tampilkan:
            baris.append(f"Kata sandi: {hasil.kandidat}")
    else:
        baris.append(
            "Hasil: tidak ditemukan di wordlist dan variasinya.")
    baris.append(f"Kata dasar diperiksa: {hasil.jumlah_kata}")
    baris.append(f"Kandidat dicoba: {hasil.jumlah_dicoba}")
    if hasil.batas_tercapai:
        baris.append(
            "Batas kandidat tercapai sebelum wordlist habis; hasil "
            "'tidak ditemukan' belum mencakup seluruh daftar.")
    baris.append(f"Durasi: {hasil.durasi_detik:.3f} detik")
    if hasil.catatan:
        baris += ["", "Catatan:"]
        baris += [f"  - {c}" for c in hasil.catatan]
    baris += ["", PERINGATAN_ETIKA]
    return "\n".join(baris)


def _perintah_audit_hash(args):
    teks = args.hash
    if teks == "-":
        teks = sys.stdin.read()
    try:
        akhiran = _akhiran_dari_args(args)
    except ValueError as exc:
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    if args.maks_kandidat <= 0:
        print("Galat: --maks-kandidat harus lebih dari nol",
              file=sys.stderr)
        return 2
    berkas = None
    if args.wordlist:
        try:
            # newline="" agar \r\n tidak diterjemahkan diam-diam;
            # pembersihan ujung baris dilakukan _kata_dari_wordlist.
            berkas = open(args.wordlist, "r", encoding="utf-8-sig",
                          newline="")
        except FileNotFoundError:
            print("Galat: berkas wordlist tidak ditemukan; periksa "
                  "lagi jalurnya.", file=sys.stderr)
            return 2
        except IsADirectoryError:
            print("Galat: jalur wordlist adalah direktori, bukan "
                  "berkas.", file=sys.stderr)
            return 2
        except OSError:
            print("Galat: berkas wordlist tidak bisa dibuka; periksa "
                  "izin bacanya.", file=sys.stderr)
            return 2
        kata_dasar = _kata_dari_wordlist(berkas)
    else:
        kata_dasar = iter(KATA_UMUM)
    try:
        hasil = audit_hash(
            teks, kata_dasar, algoritma=args.algoritma,
            pakai_mangling=not args.tanpa_mangling, akhiran=akhiran,
            maks_kandidat=args.maks_kandidat)
    except UnicodeDecodeError:
        print("Galat: wordlist bukan teks UTF-8 yang valid; ubah "
              "encoding berkasnya ke UTF-8 dulu.", file=sys.stderr)
        return 2
    except OSError:
        print("Galat: gagal membaca wordlist di tengah jalan.",
              file=sys.stderr)
        return 2
    except ValueError as exc:
        # Pesan galat audit tidak pernah menggaungkan hash masukan.
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    finally:
        if berkas is not None:
            berkas.close()
    if args.json:
        data = hasil.ke_dict(tampilkan=args.tampilkan)
        data["peringatan"] = PERINGATAN_ETIKA
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(_tampil_audit(hasil, args.tampilkan))
    return 1 if hasil.ditemukan else 0


def buat_parser():
    parser = argparse.ArgumentParser(
        prog="ujisandi",
        description="Auditor kekuatan kata sandi dan hash offline "
                    "berbahasa Indonesia.")
    parser.add_argument("--version", action="version",
                        version=f"UjiSandi {__version__}")
    sub = parser.add_subparsers(dest="perintah")

    p_nilai = sub.add_parser(
        "nilai", help="nilai kekuatan satu kata sandi (prompt tersembunyi)")
    p_nilai.add_argument("--json", action="store_true",
                         help="keluaran JSON (tanpa kata sandinya)")
    p_nilai.add_argument("--stdin", action="store_true",
                         help="baca kata sandi dari stdin (untuk skrip)")
    p_nilai.add_argument(
        "--info-pribadi", metavar="KATA,KATA",
        help="nama/kota/tanggal yang berkaitan denganmu, dipisah koma, "
             "agar ikut diperiksa")
    p_nilai.set_defaults(fungsi=_perintah_nilai)

    p_hash = sub.add_parser(
        "kenali-hash",
        help="kenali format satu hash (MD5/SHA/bcrypt/argon2/dll.)")
    p_hash.add_argument(
        "hash", metavar="HASH",
        help="hash yang dikenali, atau - untuk membaca dari stdin")
    p_hash.add_argument("--json", action="store_true",
                        help="keluaran JSON")
    p_hash.set_defaults(fungsi=_perintah_kenali_hash)

    p_audit = sub.add_parser(
        "audit-hash",
        help="audit satu hash milik sendiri melawan wordlist + "
             "aturan mangling")
    p_audit.add_argument(
        "hash", metavar="HASH",
        help="hash yang diaudit, atau - untuk membaca dari stdin")
    p_audit.add_argument(
        "--wordlist", metavar="BERKAS",
        help="berkas wordlist UTF-8, satu kata/frasa per baris "
             "(tanpa opsi ini memakai kamus bawaan)")
    p_audit.add_argument(
        "--tanpa-mangling", action="store_true",
        help="hanya coba kata apa adanya, tanpa variasi mangling")
    p_audit.add_argument(
        "--algoritma", metavar="NAMA",
        help="algoritma untuk hash hex polos (md5, sha1, sha256, "
             "sha3-256, blake2s, dll.); bawaan ditebak dari panjangnya")
    p_audit.add_argument(
        "--maks-kandidat", type=int, default=MAKS_KANDIDAT_BAWAAN,
        metavar="N",
        help=f"batas kandidat yang dicoba (bawaan {MAKS_KANDIDAT_BAWAAN})")
    p_audit.add_argument(
        "--tahun", metavar="AWAL-AKHIR",
        help="rentang tahun untuk akhiran mangling, mis. 2020-2026 "
             "(bawaan: 7 tahun terakhir termasuk tahun berjalan)")
    p_audit.add_argument(
        "--tampilkan", action="store_true",
        help="tampilkan kata sandi yang ditemukan (bawaan: tidak "
             "ditampilkan, hanya aturan manglingnya)")
    p_audit.add_argument("--json", action="store_true",
                         help="keluaran JSON")
    p_audit.set_defaults(fungsi=_perintah_audit_hash)
    return parser


def main(argv=None):
    parser = buat_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "fungsi"):
        parser.print_help()
        return 2
    return args.fungsi(args)


if __name__ == "__main__":
    raise SystemExit(main())
