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
import os
import sys

from . import __version__
from .audit import MAKS_KANDIDAT_BAWAAN, audit_hash
from .batch import audit_batch, parse_baris_batch
from .ekspor import bersihkan_teks, data_laporan, ekspor_csv, ekspor_json
from .hashid import kenali_hash
from .kebijakan import nilai_kebijakan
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


def _tampil_kebijakan(kebijakan):
    baris = [
        "",
        "Profil kebijakan terinspirasi NIST SP 800-63B-4: "
        + ("LOLOS" if kebijakan.lolos else "TIDAK LOLOS"),
    ]
    for periksa in kebijakan.pemeriksaan:
        tanda = "lolos" if periksa.lolos else "gagal"
        baris.append(
            f"  [{tanda}] {periksa.nama}: {periksa.keterangan}")
    baris += ["", "Catatan untuk sisi sistem:"]
    baris += [f"  - {c}" for c in kebijakan.catatan_sistem]
    baris += ["", "Batasan: " + kebijakan.ke_dict()["batasan"]]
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
    if (args.dengan_mfa or args.konteks) and not args.profil:
        print("Galat: --dengan-mfa/--konteks hanya berlaku bersama "
              "--profil nist-800-63b", file=sys.stderr)
        return 2
    info = []
    if args.info_pribadi:
        info = [t.strip() for t in args.info_pribadi.split(",") if t.strip()]
    konteks = []
    if args.konteks:
        konteks = [t.strip() for t in args.konteks.split(",") if t.strip()]
    kebijakan = None
    try:
        hasil = nilai(sandi, info_pribadi=info)
        if args.profil:
            kebijakan = nilai_kebijakan(
                sandi, dengan_mfa=args.dengan_mfa, konteks=konteks)
    except ValueError as exc:
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    finally:
        sandi = None
    if args.json:
        data = hasil.ke_dict()
        if kebijakan is not None:
            data["profil_kebijakan"] = kebijakan.ke_dict()
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        teks = _tampil_hasil(hasil)
        if kebijakan is not None:
            teks += "\n" + _tampil_kebijakan(kebijakan)
        print(teks)
    if hasil.skor < 3:
        return 1
    if kebijakan is not None and not kebijakan.lolos:
        return 1
    return 0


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


def _buka_wordlist(jalur):
    """Buka wordlist utf-8-sig; (berkas, iterator kata) atau None
    bila gagal (pesan galat sudah dicetak, pemanggil kembali 2)."""
    try:
        # newline="" agar \r\n tidak diterjemahkan diam-diam;
        # pembersihan ujung baris dilakukan _kata_dari_wordlist.
        berkas = open(jalur, "r", encoding="utf-8-sig", newline="")
    except FileNotFoundError:
        print("Galat: berkas wordlist tidak ditemukan; periksa "
              "lagi jalurnya.", file=sys.stderr)
        return None
    except IsADirectoryError:
        print("Galat: jalur wordlist adalah direktori, bukan "
              "berkas.", file=sys.stderr)
        return None
    except OSError:
        print("Galat: berkas wordlist tidak bisa dibuka; periksa "
              "izin bacanya.", file=sys.stderr)
        return None
    return berkas, _kata_dari_wordlist(berkas)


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
        dibuka = _buka_wordlist(args.wordlist)
        if dibuka is None:
            return 2
        berkas, kata_dasar = dibuka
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


def _tampil_batch(hasil, tampilkan):
    baris = [
        "Ringkasan audit batch:",
        f"  Jumlah hash: {len(hasil.baris)}",
        f"  Ditemukan: {hasil.jumlah_ditemukan}",
        f"  Galat: {hasil.jumlah_galat}",
        f"  Kata dasar unik diperiksa: {hasil.jumlah_kata}",
        f"  Pemeriksaan kandidat x hash: {hasil.jumlah_pemeriksaan} "
        f"dari batas total {hasil.maks_kandidat}",
        f"  Durasi: {hasil.durasi_detik:.3f} detik",
    ]
    if hasil.batas_tercapai:
        baris.append(
            "  Batas total kandidat tercapai sebelum seluruh batch "
            "selesai; baris berstatus 'batas' belum mencakup "
            "seluruh wordlist.")
    baris += ["", "Hasil per baris:"]
    for b in hasil.baris:
        label = bersihkan_teks(b.label) or "-"
        teks = f"  Baris {b.nomor} [{label}] {b.status}"
        if b.algoritma:
            teks += f" ({b.algoritma})"
        if b.duplikat:
            teks += " [duplikat]"
        baris.append(teks)
        if b.status == "ditemukan":
            baris.append(f"    Aturan mangling: {b.aturan}")
            if tampilkan:
                baris.append(f"    Kata sandi: {b.kandidat}")
        if b.pesan:
            baris.append(f"    Pesan: {bersihkan_teks(b.pesan)}")
        for catatan in b.catatan:
            baris.append(f"    Catatan: {bersihkan_teks(catatan)}")
    baris += ["", PERINGATAN_ETIKA]
    return "\n".join(baris)


def _jalur_sama(satu, dua):
    """Dua jalur menunjuk berkas yang sama (symlink/hardlink ikut)."""
    if os.path.realpath(satu) == os.path.realpath(dua):
        return True
    try:
        return os.path.samefile(satu, dua)
    except OSError:
        return False


def _validasi_jalur_ekspor(args):
    """Periksa jalur ekspor SEBELUM audit dimulai.

    Mengembalikan pesan galat, atau None bila semua jalur aman.
    Audit batch bisa mahal (PBKDF2/scrypt), jadi jalur yang pasti
    gagal (direktori, induk tidak ada, tidak bisa ditulis) dan
    tabrakan jalur (JSON=CSV, atau ekspor menimpa berkas daftar
    hash/wordlist masukan) ditolak di awal, bukan setelah audit
    selesai dan hasilnya hilang atau masukannya tertimpa.
    """
    ekspor = []
    if args.ekspor_json:
        ekspor.append(("JSON", args.ekspor_json))
    if args.ekspor_csv:
        ekspor.append(("CSV", args.ekspor_csv))
    if len(ekspor) == 2 and _jalur_sama(ekspor[0][1], ekspor[1][1]):
        return ("--ekspor-json dan --ekspor-csv menunjuk berkas "
                "yang sama; beri dua berkas berbeda agar yang satu "
                "tidak menimpa yang lain")
    masukan = [("berkas daftar hash", args.berkas)]
    if args.wordlist:
        masukan.append(("berkas wordlist", args.wordlist))
    for jenis, jalur in ekspor:
        for nama_masukan, jalur_masukan in masukan:
            if _jalur_sama(jalur, jalur_masukan):
                return (f"jalur ekspor {jenis} sama dengan "
                        f"{nama_masukan} masukan; ekspor ditolak "
                        "agar berkas masukan tidak tertimpa laporan")
    for jenis, jalur in ekspor:
        # Ikuti symlink: yang menentukan bisa/tidaknya ditulis
        # adalah berkas tujuannya, bukan tautannya.
        tujuan = os.path.realpath(jalur)
        if os.path.isdir(tujuan):
            return (f"jalur ekspor {jenis} adalah direktori, "
                    "bukan berkas")
        if os.path.exists(tujuan):
            if not os.access(tujuan, os.W_OK):
                return (f"berkas ekspor {jenis} tidak bisa ditulis; "
                        "periksa izin tulisnya")
        else:
            induk = os.path.dirname(tujuan) or "."
            if not os.path.isdir(induk):
                return (f"direktori induk jalur ekspor {jenis} "
                        "tidak ada; buat direktorinya dulu atau "
                        "pilih jalur lain")
            if not os.access(induk, os.W_OK):
                return (f"direktori induk jalur ekspor {jenis} "
                        "tidak bisa ditulis; periksa izin tulisnya")
    return None


def _tulis_ekspor(jalur, isi, jenis):
    """Tulis berkas ekspor; True bila berhasil."""
    try:
        with open(jalur, "w", encoding="utf-8", newline="") as berkas:
            berkas.write(isi)
    except IsADirectoryError:
        print(f"Galat: jalur ekspor {jenis} adalah direktori, "
              "bukan berkas.", file=sys.stderr)
        return False
    except OSError:
        print(f"Galat: berkas ekspor {jenis} tidak bisa ditulis; "
              "periksa jalurnya dan izin tulisnya.", file=sys.stderr)
        return False
    return True


def _perintah_audit_batch(args):
    try:
        akhiran = _akhiran_dari_args(args)
    except ValueError as exc:
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    if args.maks_kandidat <= 0:
        print("Galat: --maks-kandidat harus lebih dari nol",
              file=sys.stderr)
        return 2
    galat_ekspor = _validasi_jalur_ekspor(args)
    if galat_ekspor:
        print(f"Galat: {galat_ekspor}.", file=sys.stderr)
        return 2
    try:
        with open(args.berkas, "r", encoding="utf-8-sig",
                  newline="") as berkas_hash:
            baris = parse_baris_batch(berkas_hash.readlines())
    except FileNotFoundError:
        print("Galat: berkas daftar hash tidak ditemukan; periksa "
              "lagi jalurnya.", file=sys.stderr)
        return 2
    except IsADirectoryError:
        print("Galat: jalur daftar hash adalah direktori, bukan "
              "berkas.", file=sys.stderr)
        return 2
    except UnicodeDecodeError:
        print("Galat: berkas daftar hash bukan teks UTF-8 yang "
              "valid; ubah encoding berkasnya ke UTF-8 dulu.",
              file=sys.stderr)
        return 2
    except OSError:
        print("Galat: berkas daftar hash tidak bisa dibuka; periksa "
              "izin bacanya.", file=sys.stderr)
        return 2
    if not baris:
        print("Galat: berkas daftar hash kosong (tidak ada baris "
              "hash; hanya baris kosong/komentar).", file=sys.stderr)
        return 2
    berkas = None
    if args.wordlist:
        dibuka = _buka_wordlist(args.wordlist)
        if dibuka is None:
            return 2
        berkas, kata_dasar = dibuka
    else:
        kata_dasar = iter(KATA_UMUM)
    try:
        hasil = audit_batch(
            baris, kata_dasar,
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
        print(f"Galat: {exc}", file=sys.stderr)
        return 2
    finally:
        if berkas is not None:
            berkas.close()
    # Laporan terminal dicetak DULU, baru ekspor ditulis: bila
    # penulisan ekspor tetap gagal (mis. izin berubah di tengah
    # jalan), hasil audit yang sudah mahal dihitung tidak hilang.
    if args.json:
        print(json.dumps(data_laporan(hasil, tampilkan=args.tampilkan),
                         ensure_ascii=False, indent=2))
    else:
        print(_tampil_batch(hasil, args.tampilkan))
    # Ekspor tidak pernah memuat plaintext, walau --tampilkan dipakai
    # untuk keluaran terminal di atas.
    if args.ekspor_json and not _tulis_ekspor(
            args.ekspor_json, ekspor_json(hasil), "JSON"):
        return 2
    if args.ekspor_csv and not _tulis_ekspor(
            args.ekspor_csv, ekspor_csv(hasil), "CSV"):
        return 2
    # Kode keluar batch: 1 ada yang ditemukan; 0 tidak ada temuan dan
    # minimal satu baris berhasil diaudit (galat sebagian tetap
    # dilaporkan); 2 semua baris galat.
    if hasil.jumlah_ditemukan:
        return 1
    if any(b.status != "galat" for b in hasil.baris):
        return 0
    return 2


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
    p_nilai.add_argument(
        "--profil", choices=["nist-800-63b"], metavar="PROFIL",
        help="periksa juga terhadap profil kebijakan kata sandi "
             "(nist-800-63b: terinspirasi NIST SP 800-63B-4, bukan "
             "klaim patuh NIST); kode keluar 0 hanya bila skor >= 3 "
             "DAN profil lolos, 1 bila tidak, 2 masukan tidak valid")
    p_nilai.add_argument(
        "--dengan-mfa", action="store_true",
        help="kata sandi adalah bagian MFA, jadi panjang minimum "
             "profil 8 karakter (bukan 15 faktor tunggal)")
    p_nilai.add_argument(
        "--konteks", metavar="KATA,KATA",
        help="kata khas layanan/pengguna (nama layanan, nama "
             "pengguna) dipisah koma, ikut disaring profil")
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

    p_batch = sub.add_parser(
        "audit-batch",
        help="audit berkas daftar hash milik sendiri sekaligus",
        description="Audit berkas daftar hash (satu per baris, boleh "
                    "label<TAB>hash, # komentar tanpa tab, baris "
                    "kosong dilewati) melawan satu wordlist.",
        epilog="Kode keluar: 1 bila ada hash yang ditemukan; 0 bila "
               "tidak ada yang ditemukan dan minimal satu baris "
               "berhasil diaudit (baris galat sebagian tetap "
               "dilaporkan); 2 bila berkas tidak terbaca/kosong "
               "atau semua baris galat. --maks-kandidat adalah "
               "batas TOTAL pemeriksaan kandidat x hash seluruh "
               "batch, bukan per hash. Ekspor JSON/CSV tidak "
               "pernah memuat plaintext, walau --tampilkan dipakai.")
    p_batch.add_argument(
        "berkas", metavar="BERKAS",
        help="berkas daftar hash UTF-8 (BOM aman), format hash saja "
             "atau label<TAB>hash per baris")
    p_batch.add_argument(
        "--wordlist", metavar="BERKAS",
        help="berkas wordlist UTF-8 (BOM aman), satu kata/frasa per "
             "baris (tanpa opsi ini memakai kamus bawaan); wordlist "
             "kosong adalah galat kode 2")
    p_batch.add_argument(
        "--tanpa-mangling", action="store_true",
        help="hanya coba kata apa adanya, tanpa variasi mangling")
    p_batch.add_argument(
        "--maks-kandidat", type=int, default=MAKS_KANDIDAT_BAWAAN,
        metavar="N",
        help="batas TOTAL pemeriksaan kandidat x hash seluruh "
             f"batch, bukan per hash (bawaan {MAKS_KANDIDAT_BAWAAN})")
    p_batch.add_argument(
        "--tahun", metavar="AWAL-AKHIR",
        help="rentang tahun untuk akhiran mangling, mis. 2020-2026 "
             "(bawaan: 7 tahun terakhir termasuk tahun berjalan)")
    p_batch.add_argument(
        "--tampilkan", action="store_true",
        help="tampilkan kata sandi yang ditemukan di keluaran "
             "terminal saja (ekspor JSON/CSV tidak pernah memuat "
             "plaintext)")
    p_batch.add_argument(
        "--ekspor-json", metavar="BERKAS",
        help="tulis laporan JSON ke berkas (tanpa plaintext)")
    p_batch.add_argument(
        "--ekspor-csv", metavar="BERKAS",
        help="tulis laporan CSV ke berkas (tanpa plaintext, aman "
             "dari formula-injection)")
    p_batch.add_argument("--json", action="store_true",
                         help="keluaran JSON ke terminal")
    p_batch.set_defaults(fungsi=_perintah_audit_batch)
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
