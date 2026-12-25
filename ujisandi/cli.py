"""Antarmuka baris perintah UjiSandi.

Kata sandi dibaca lewat prompt tersembunyi secara bawaan. Opsi --stdin
tersedia untuk skrip/pipa; kata sandi tidak pernah diterima sebagai
argumen baris perintah (tercatat di riwayat shell dan daftar proses)
dan tidak pernah dicetak kembali.
"""

import argparse
import getpass
import json
import sys

from . import __version__
from .hashid import kenali_hash
from .kekuatan import nilai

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
