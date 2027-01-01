# UjiSandi

Auditor kekuatan kata sandi dan hash **offline** berbahasa Indonesia.
Kata sandi yang kamu nilai tidak pernah dikirim ke jaringan, tidak ditulis
ke berkas, dan tidak ditampilkan kembali di layar — penilaian terjadi
sepenuhnya di komputermu sendiri.

Banyak situs "cek kekuatan kata sandi" meminta kamu mengetikkan kata sandi
asli ke halaman web orang lain. Itu kebiasaan yang berbahaya. UjiSandi
memberi penilaian yang sama jujurnya — pola kamus, urutan, pengulangan,
pola papan ketik, tanggal, dan info pribadi ikut diperhitungkan, bukan
sekadar panjang dan campuran huruf — tanpa kata sandimu meninggalkan mesin.

Selain menilai, UjiSandi bisa mengaudit hash milikmu sendiri melawan
wordlist + aturan mangling (variasi kapitalisasi, akhiran angka/tahun,
leet, balik) seperti yang dilakukan penyerang — supaya kamu tahu kata
sandi mana yang mudah ditebak sebelum orang lain yang membuktikannya.
Sejak Day-3 audit itu bisa sekaligus untuk satu berkas daftar hash
(`audit-batch`) dengan laporan JSON/CSV yang aman dibagikan, dan
penilaian bisa ditambah profil kebijakan terinspirasi NIST SP 800-63B-4
(`nilai --profil nist-800-63b`).

Hanya memakai pustaka standar Python 3.9+. Tidak ada dependensi, tidak
ada jaringan.

**Versi 0.2.0** merangkum empat perintahnya: `nilai` (skor kekuatan +
profil kebijakan opsional), `kenali-hash` (pengenalan format hash),
`audit-hash` (audit satu hash milik sendiri melawan wordlist + mangling),
dan `audit-batch` (audit satu berkas daftar hash sekaligus, dengan ekspor
laporan JSON/CSV tanpa plaintext). Day-4 adalah hari pengerasan sebelum
rilis ini — lihat catatan audit di roadmap di bawah.

## Cara pakai

### Menilai kata sandi: `nilai`

```bash
python3 -m ujisandi nilai
```

Kata sandi dibaca lewat prompt tersembunyi (`getpass`): tidak terlihat di
layar dan tidak tercatat di riwayat shell. Jangan pernah menulis kata sandi
asli sebagai argumen baris perintah.

Contoh di bawah memakai `--stdin` supaya keluarannya bisa ditampilkan di
README ini; cara itu hanya untuk kata sandi contoh/dummy atau skrip,
karena perintahnya tercatat di riwayat shell.

Kata sandi lemah yang klasik:

```console
$ printf 'password123' | python3 -m ujisandi nilai --stdin
Skor: 1/4 — Lemah
Entropi efektif: 10.0 bit (panjang 11 karakter)

Perkiraan waktu retak:
  Online, dibatasi rate-limit: sekitar 10 jam
  Online, tanpa rate-limit: sekitar 2 menit
  Offline, hash lambat (bcrypt/argon2): sekejap
  Offline, hash cepat (MD5/SHA-1): sekejap

Pola yang terdeteksi:
  - Mengandung kata umum dari kamus kata sandi bocor; penyerang mencoba kata-kata ini paling dulu.

Saran:
  - Perpanjang jadi minimal 12 karakter — panjang mengalahkan kerumitan simbol.
  - Hindari satu kata umum; gabungkan beberapa kata yang tidak berhubungan jadi frasa.
  - Pertimbangkan pengelola kata sandi (password manager) agar tiap akun punya kata sandi acak yang berbeda.
```

Frasa beberapa kata yang tidak berhubungan jauh lebih kuat, tanpa simbol
aneh-aneh:

```console
$ printf 'kuda baterai jepit kertas benar' | python3 -m ujisandi nilai --stdin
Skor: 4/4 — Sangat kuat
Entropi efektif: 55.0 bit (panjang 31 karakter)

Perkiraan waktu retak:
  Online, dibatasi rate-limit: lebih dari sepuluh ribu tahun
  Online, tanpa rate-limit: lebih dari sepuluh ribu tahun
  Offline, hash lambat (bcrypt/argon2): lebih dari sepuluh ribu tahun
  Offline, hash cepat (MD5/SHA-1): sekitar 1 bulan

Pola yang terdeteksi:
  - Berbentuk frasa beberapa kata; kekuatannya datang dari jumlah kata dan ketidakumumannya, bukan dari simbol.

Saran:
  - Sudah kuat. Pastikan kata sandi ini unik untuk akun ini saja dan aktifkan verifikasi dua langkah.
```

Opsi lain:

```bash
python3 -m ujisandi nilai --json
# keluaran JSON untuk skrip; kata sandinya sendiri tidak pernah ikut

python3 -m ujisandi nilai --info-pribadi hafizd,bandung,2005
# nama/kota/tahun yang berkaitan denganmu ikut diperiksa sebagai pola lemah
```

Kode keluar `nilai`: `0` bila skor minimal 3 (kuat), `1` bila lebih lemah,
`2` bila masukan tidak valid (mis. kosong). Jadi perintah ini bisa dipakai
sebagai gerbang di skrip: lanjut hanya kalau kode keluarnya `0`.

### Mengenali format hash: `kenali-hash`

Punya string hash dari basis data lama dan tidak tahu itu format apa?

```console
$ python3 -m ujisandi kenali-hash 5d41402abc4b2a76b9719d911017c592
Format yang paling mungkin:
  > MD5 (keyakinan sedang) — 128 bit; sangat umum, dan sudah tidak layak untuk kata sandi
  - NTLM (keyakinan rendah) — hash kata sandi Windows; bentuknya identik dengan MD5
  - MD4 (keyakinan rendah) — pendahulu MD5, kini jarang ditemui

Catatan:
  - Hash heksadesimal polos tidak membawa label algoritma, jadi daftar ini adalah kemungkinan dari panjangnya saja — konteks asal hash (sistem apa, dari berkas apa) yang menentukan.
  - Hash cepat tanpa salt seperti ini tidak layak menyimpan kata sandi: GPU modern mencoba miliaran tebakan per detik. Untuk kata sandi pakai argon2id, bcrypt, atau scrypt.
```

Format yang membawa labelnya sendiri dikenali dengan keyakinan tinggi,
termasuk parameternya:

```console
$ python3 -m ujisandi kenali-hash '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
Format yang paling mungkin:
  > bcrypt ($2a$) (keyakinan tinggi) — hash kata sandi bcrypt, faktor biaya 10 (2^10 putaran), salt dan hash dalam satu string

Catatan:
  - Ini hash kata sandi yang memang dirancang lambat dan ber-salt — pilihan yang benar untuk menyimpan kata sandi, asal parameternya cukup kuat dan diperbarui berkala.
```

```console
$ python3 -m ujisandi kenali-hash '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG'
Format yang paling mungkin:
  > argon2id (keyakinan tinggi) — hash kata sandi argon2id versi 19, memori 65536 KiB, 3 putaran, paralelisme 4

Catatan:
  - Ini hash kata sandi yang memang dirancang lambat dan ber-salt — pilihan yang benar untuk menyimpan kata sandi, asal parameternya cukup kuat dan diperbarui berkala.
```

Format yang dikenali antara lain MD5/NTLM/MD4, keluarga SHA-1/SHA-2/SHA-3/
BLAKE2 dari panjang heksadesimalnya, bcrypt, argon2i/argon2id, scrypt,
PBKDF2, MySQL41, dan hash Unix crypt (`$1$`, `$5$`, `$6$`).
Tambahkan `--json` untuk keluaran JSON, atau beri `-` sebagai argumen untuk
membaca hash dari stdin. Berkas `contoh/hash-contoh.txt` berisi hash contoh
publik untuk dicoba.

### Mengaudit hash milik sendiri: `audit-hash`

Mengetahui formatnya saja belum menjawab pertanyaan terpenting: apakah
kata sandi di balik hash itu mudah ditebak? `audit-hash` mencobakan
setiap kata di wordlist beserta variasi manglingnya — bentuk asli,
huruf kecil/besar, kapital-awal, balik, leet (`p@ssw0rd`), kata ganda,
dan akhiran angka/tanda/tahun yang lazim ditempelkan orang — melawan
satu hash, persis urutan tebakan penyerang pada umumnya.

**Etika dulu:** hanya audit hash milikmu sendiri, atau yang kamu punya
izin tertulis untuk mengujinya. Peringatan itu dicetak di setiap
keluaran, dan memang disengaja.

Contoh berikut memakai berkas latihan di `contoh/`: wordlist 24 kata
dummy Indonesia (`contoh/wordlist-contoh.txt`) dan hash dummy yang
sengaja lemah (`contoh/hash-audit-contoh.txt`). Hash pertama ketemu
hanya dalam 25 tebakan:

```console
$ python3 -m ujisandi audit-hash d7e5b94bf3887cd7b420662388c14870 --wordlist contoh/wordlist-contoh.txt
Algoritma: MD5
Hasil: DITEMUKAN — kata sandi ini lemah, ganti segera.
Aturan mangling: kapital-awal+akhiran-123
Kata dasar diperiksa: 1
Kandidat dicoba: 25
Durasi: 0.000 detik

Catatan:
  - 32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM dan MD4, yang tidak diaudit di sini.
  - Hash cepat tanpa salt: satu wordlist besar selesai dalam sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan berarti aman.

Peringatan: hanya audit hash milikmu sendiri (atau yang kamu punya izin tertulis untuk mengujinya).
```

Perhatikan: kata sandi yang ketemu **tidak ditampilkan**. Laporan audit
cukup menyebut aturan mangling yang berhasil — itu sudah membuktikan
kata sandinya lemah tanpa menyebarkan plaintext-nya ke layar, log, atau
tangkapan layar. Kalau kamu memang perlu melihatnya (mis. untuk
memastikan akun mana yang harus diganti), minta secara eksplisit dengan
`--tampilkan`; tanpa opsi itu plaintext tidak masuk keluaran teks
maupun JSON.

Hash ketiga di berkas contoh adalah MD5 dari frasa beberapa kata yang
tidak berhubungan. Seluruh wordlist contoh beserta 1.279 variasinya
tidak menemukannya:

```console
$ python3 -m ujisandi audit-hash 5e1bfd1ba2670c09730fd6512118b3f6 --wordlist contoh/wordlist-contoh.txt
Algoritma: MD5
Hasil: tidak ditemukan di wordlist dan variasinya.
Kata dasar diperiksa: 24
Kandidat dicoba: 1279
Durasi: 0.003 detik

Catatan:
  - 32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM dan MD4, yang tidak diaudit di sini.
  - Hash cepat tanpa salt: satu wordlist besar selesai dalam sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan berarti aman.

Peringatan: hanya audit hash milikmu sendiri (atau yang kamu punya izin tertulis untuk mengujinya).
```

"Tidak ditemukan" hanya berarti tidak ada di wordlist ini. Daftar kata
bocor yang dipakai penyerang berisi jutaan kata, dan GPU mereka
mencoba miliaran hash cepat per detik — jadi hasil bersih di sini
bukan jaminan aman, apalagi untuk hash cepat tanpa salt seperti MD5.

Opsi `audit-hash`:

```bash
python3 -m ujisandi audit-hash <hash>
# tanpa --wordlist: memakai kamus bawaan 305 kata umum

python3 -m ujisandi audit-hash <hash> --wordlist daftar-kataku.txt
# wordlist UTF-8 milikmu sendiri, satu kata/frasa per baris;
# dibaca streaming, jadi berkas besar tidak memenuhi memori

python3 -m ujisandi audit-hash <hash> --tanpa-mangling
# hanya kata apa adanya, tanpa variasi

python3 -m ujisandi audit-hash <hash> --tahun 1990-2010
# rentang tahun akhiran mangling (bawaan: 7 tahun terakhir)

python3 -m ujisandi audit-hash <hash> --algoritma sha3-256
# untuk hash hex polos yang algoritmanya kamu ketahui pasti;
# tanpa opsi ini algoritma ditebak dari panjang hex-nya

python3 -m ujisandi audit-hash <hash> --maks-kandidat 100000
# batas kandidat yang dicoba (bawaan 5.000.000); bila batas tercapai
# sebelum wordlist habis, keluaran mengatakannya terus terang

python3 -m ujisandi audit-hash - --json < hash.txt
# hash dari stdin, keluaran JSON untuk skrip
```

Format yang bisa diaudit hanya dengan pustaka standar Python:

- hex tanpa salt: MD5, SHA-1, SHA-224/256/384/512 (ditebak dari
  panjangnya), plus SHA3 dan BLAKE2 bila disebut lewat `--algoritma`;
- MySQL41 (`*` + 40 hex);
- PBKDF2 format Django (`pbkdf2_sha256$iterasi$salt$hash`) dan passlib;
- scrypt format Werkzeug (`scrypt:N:r:p$salt$hash`) dan PHC
  (`$scrypt$ln=...,r=...,p=...$salt$hash`).

Yang **tidak** bisa diaudit di sini, dan ditolak dengan penjelasan
jujur alih-alih diam-diam dianggap tidak ketemu: **bcrypt dan argon2**
— keduanya tidak ada di pustaka standar Python — serta hash crypt Unix
(`$1$`, `$5$`, `$6$`, `$7$`). Untuk hash itu, pakai `kenali-hash` untuk
memeriksa parameternya, atau alat khusus seperti John/Hashcat untuk
audit wordlist. Parameter yang tidak masuk akal (iterasi PBKDF2 atau
parameter scrypt raksasa, target terpotong) juga ditolak: hash target
adalah masukan tak tepercaya dan tidak boleh membuat audit menggantung
atau menghabiskan RAM mesinmu sendiri — parameter sebesar itu justru
tanda hashnya kuat.

Kode keluar `audit-hash`: `1` bila kata sandi **ditemukan** (ganti
segera), `0` bila tidak ditemukan di wordlist ini, `2` bila masukan
tidak valid (format tidak didukung, wordlist tidak ada/bukan UTF-8,
dan sebagainya). Perhatikan bedanya dengan `nilai`, yang memakai `0`
untuk "kuat": keduanya dirancang agar skrip berhenti pada kabar buruk
— `nilai` lanjut hanya kalau `0`, `audit-hash` wajib bertindak kalau
`1`.

### Mengaudit banyak hash sekaligus: `audit-batch`

Punya satu berkas daftar hash milikmu sendiri (mis. ekspor basis data
lama yang mau kamu periksa sebelum migrasi)? `audit-batch` mengaudit
semuanya melawan satu wordlist dalam sekali jalan: kandidat dibangkitkan
sekali lalu dicocokkan ke semua hash yang belum ketemu, jadi wordlist
tidak dibaca ulang per hash.

Format berkasnya satu hash per baris, boleh berlabel lewat tab:

```text
# komentar diawali # tanpa tab; baris kosong dilewati
akun-dummy-lemah	d7e5b94bf3887cd7b420662388c14870
akun-dummy-bcrypt	$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy
akun-dummy-kuat	5e1bfd1ba2670c09730fd6512118b3f6
akun-dummy-duplikat	d7e5b94bf3887cd7b420662388c14870
```

Baris ber-tab selalu dibaca sebagai `label<TAB>hash` — label yang
diawali `#` pun tidak hilang dianggap komentar. Berkas daftar hash dan
wordlist sama-sama dibuka sebagai UTF-8 dengan BOM aman (`utf-8-sig`),
jadi berkas yang disimpan editor Windows dengan BOM di awal tetap
terbaca benar, termasuk kata pertama wordlist-nya. Berkas contoh dummy
di atas ada di `contoh/batch-contoh.txt` (semua hash-nya dummy berlabel
jelas); menjalankannya melawan wordlist contoh menghasilkan persis ini:

```console
$ python3 -m ujisandi audit-batch contoh/batch-contoh.txt --wordlist contoh/wordlist-contoh.txt
Ringkasan audit batch:
  Jumlah hash: 4
  Ditemukan: 2
  Galat: 1
  Kata dasar unik diperiksa: 24
  Pemeriksaan kandidat x hash: 1304 dari batas total 5000000
  Durasi: 0.004 detik

Hasil per baris:
  Baris 23 [akun-dummy-lemah] ditemukan (MD5)
    Aturan mangling: kapital-awal+akhiran-123
    Catatan: 32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM dan MD4, yang tidak diaudit di sini.
    Catatan: Hash cepat tanpa salt: satu wordlist besar selesai dalam sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan berarti aman.
  Baris 24 [akun-dummy-bcrypt] galat
    Pesan: hash bcrypt tidak bisa diaudit dengan pustaka standar Python saja (tidak ada bcrypt di stdlib) — gunakan kenali-hash untuk memeriksa parameternya, atau alat khusus seperti John/Hashcat untuk audit wordlist
  Baris 25 [akun-dummy-kuat] tidak-ditemukan (MD5)
    Catatan: 32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM dan MD4, yang tidak diaudit di sini.
    Catatan: Hash cepat tanpa salt: satu wordlist besar selesai dalam sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan berarti aman.
  Baris 26 [akun-dummy-duplikat] ditemukan (MD5) [duplikat]
    Aturan mangling: kapital-awal+akhiran-123
    Catatan: 32 hex diasumsikan MD5; bentuk yang sama juga dipakai NTLM dan MD4, yang tidak diaudit di sini.
    Catatan: Hash cepat tanpa salt: satu wordlist besar selesai dalam sekejap di GPU penyerang, jadi 'tidak ketemu di sini' bukan berarti aman.

Peringatan: hanya audit hash milikmu sendiri (atau yang kamu punya izin tertulis untuk mengujinya).
```

(Durasi bisa berbeda tipis antar mesin; sisanya persis.)

Hal-hal yang disengaja dari desainnya:

- **Galat per-baris, bukan batal semua.** Baris rusak atau format yang
  tidak bisa diaudit (bcrypt/argon2 di tengah daftar, seperti baris 24)
  menjadi baris berstatus `galat` dengan pesan jujur; baris lain tetap
  diaudit dan dilaporkan.
- **Dedup kata dan hash.** Kata dasar duplikat di wordlist hanya dicoba
  sekali (urutan pertama dipertahankan), dan hash yang sama hanya
  diaudit sekali — baris duplikatnya ditandai `[duplikat]` dan memakai
  hasil yang sama. Untuk hash hex murni dan MySQL41, beda kapital
  dianggap hash yang sama; format berlabel PBKDF2/scrypt tidak, karena
  base64 di dalamnya peka kapital. Tukar-menukarnya: kata dasar unik
  disimpan di memori, jadi wordlist raksasa memakan RAM sebanding
  jumlah kata uniknya — untuk wordlist sebesar itu, saring dulu
  duplikatnya di luar atau terima pemakaian memorinya.
- **`--maks-kandidat` adalah batas TOTAL seluruh batch** (bawaan
  5.000.000 pemeriksaan kandidat × hash), bukan per hash. Batch berisi
  N hash lambat (PBKDF2/scrypt) tidak diam-diam menjadi N kali batas;
  baris yang belum selesai saat batas tercapai ditandai terus terang
  sebagai kena batas, bukan dilaporkan bersih.
- **Wordlist kosong adalah galat** (kode keluar `2`), bukan hasil
  "tidak ditemukan" dengan nol pemeriksaan yang menyesatkan.

Kode keluar `audit-batch`: `1` bila ada hash yang **ditemukan** (ganti
segera); `0` bila tidak ada yang ditemukan dan minimal satu baris
berhasil diaudit — baris galat sebagian tetap dilaporkan di keluaran,
jadi periksa juga jumlah galatnya; `2` bila berkas tidak terbaca,
kosong, wordlist kosong, atau **semua** baris galat (tidak ada yang
benar-benar teraudit, jadi "bersih" akan bohong).

Opsi lain sama seperti `audit-hash`: `--tanpa-mangling`, `--tahun
AWAL-AKHIR`, dan `--tampilkan` (hanya keluaran terminal — lihat ekspor
di bawah). Tanpa `--wordlist`, kamus bawaan 305 kata yang dipakai.
Tambahkan `--json` untuk keluaran JSON ke terminal.

### Ekspor laporan JSON/CSV tanpa plaintext

```bash
python3 -m ujisandi audit-batch daftar-hash.txt --wordlist daftar-kataku.txt \
    --ekspor-json laporan.json --ekspor-csv laporan.csv
```

Laporan ekspor dirancang aman dibagikan ke tim: isinya nomor baris,
label, status, algoritma, aturan mangling yang berhasil, jumlah
kandidat, dan pesan/catatan — **tidak pernah plaintext** kata sandi yang
ditemukan. Itu berlaku bahkan bila `--tampilkan` dipakai untuk keluaran
terminal; tidak ada opsi ekspor-plaintext sama sekali, jadi laporan
tidak bisa bocor hanya karena satu bendera lupa dimatikan. Aturan
manglingnya saja sudah cukup bukti untuk memaksa ganti kata sandi.

Label dan pesan di laporan berasal dari berkas masukan, jadi diperlakukan
sebagai teks tak tepercaya:

- **CSV aman dari formula-injection.** Sel yang diawali `=`, `+`, `-`,
  `@`, `|`, atau `%` — termasuk setelah whitespace/tab, dan termasuk
  setelah ZWNJ/ZWJ yang dipertahankan (lihat poin berikutnya) — diberi
  awalan apostrof, sehingga label seperti `=rumus` dibaca spreadsheet
  sebagai teks biasa, bukan rumus yang dieksekusi saat berkas dibuka.
  Quoting koma dan kutip mengikuti modul `csv` Python.
- **Karakter kontrol, bidi, dan format tak terlihat dibuang** dari label,
  pesan, dan catatan di ekspor JSON maupun CSV maupun keluaran terminal:
  karakter kontrol (termasuk ESC untuk kode ANSI), pembalik arah teks
  (U+202A–U+202E/U+2066–U+2069), dan kategori format Unicode Cf — antara
  lain ZWSP (U+200B), penanda arah LRM/RLM/ALM (U+200E/U+200F/U+061C),
  soft hyphen (U+00AD), dan BOM (U+FEFF) — supaya laporan tidak bisa
  menyembunyikan atau menyamarkan tampilan teksnya sendiri. Pengecualian
  yang disengaja: ZWNJ (U+200C) dan ZWJ (U+200D) **dipertahankan**,
  karena keduanya pembentuk huruf yang sah dalam skrip Arab/Persia/Indic;
  label yang diawali keduanya tetap ter-escape dari formula-injection.
- **Jalur ekspor divalidasi sebelum audit dimulai.** `--ekspor-json` /
  `--ekspor-csv` yang menunjuk direktori, direktori induk yang tidak ada,
  atau berkas yang tidak bisa ditulis ditolak di awal dengan kode keluar
  `2` — bukan setelah audit (yang untuk hash lambat PBKDF2/scrypt bisa
  mahal) selesai. Tabrakan jalur juga ditolak sebelum audit: kedua ekspor
  ke berkas yang sama, atau ekspor yang sama dengan berkas daftar hash /
  wordlist masukan (termasuk lewat symlink/hardlink), adalah galat jelas
  kode `2` dan berkas masukan tidak tertimpa. Laporan terminal dicetak
  lebih dulu sebelum ekspor ditulis, jadi kegagalan tulis di tengah jalan
  pun tidak menghilangkan hasil auditnya.

### Profil kebijakan terinspirasi NIST SP 800-63B-4

```bash
python3 -m ujisandi nilai --profil nist-800-63b
python3 -m ujisandi nilai --profil nist-800-63b --dengan-mfa
python3 -m ujisandi nilai --profil nist-800-63b --konteks namalayanan,namauser
```

Opsi `--profil` menambahkan pemeriksaan kebijakan di samping skor
kekuatan biasa, mengikuti angka SP 800-63B-4 (final 31 Juli 2025,
§3.1.1.2): kata sandi faktor tunggal minimal **15 karakter**; sebagai
bagian MFA minimal **8 karakter** (`--dengan-mfa`); sistem sebaiknya
menerima panjang maksimum setidaknya **64 karakter** termasuk spasi dan
Unicode; **tanpa aturan komposisi** (tidak wajib campuran
huruf/angka/simbol); **tanpa pergantian berkala** (ganti hanya bila ada
bukti kompromi); dan kata sandi baru **disaring utuh** terhadap daftar
blokir kata yang umum, mudah ditebak, atau pernah bocor — di sini
kamus lokal ringkas plus kata konteks layanan/pengguna dari
`--konteks`, ditambah penolakan pengulangan blok dan deret berurutan
panjang. Catatan sisi sistem (terima paste/password manager,
rate-limit, hash lambat ber-salt) ikut dicetak sebagai pengingat.

Contoh frasa kuat yang sama seperti di atas, kini dengan profilnya
(bagian skornya sama persis, profilnya menyusul):

```console
$ printf 'kuda baterai jepit kertas benar' | python3 -m ujisandi nilai --stdin --profil nist-800-63b
Skor: 4/4 — Sangat kuat
...
Profil kebijakan terinspirasi NIST SP 800-63B-4: LOLOS
  [lolos] panjang-minimum: panjang 31 karakter; minimum 15 untuk kata sandi faktor tunggal (SP 800-63B-4 §3.1.1.2)
  [lolos] saring-daftar-blokir: kata sandi utuh tidak ada di daftar blokir lokal (kamus ringkas; bukan korpus bocoran)
  [lolos] tanpa-pola-berulang-berurutan: bukan pengulangan blok atau deret berurutan panjang

Catatan untuk sisi sistem:
  - Tanpa aturan komposisi: jangan wajibkan campuran huruf besar/kecil, angka, dan simbol — panjang dan penyaringan yang bekerja.
  - Tanpa pergantian berkala: ganti kata sandi hanya bila ada bukti kompromi, bukan karena kalender.
  - Terima panjang maksimum setidaknya 64 karakter, termasuk spasi dan Unicode, tanpa pemotongan diam-diam.
  - Izinkan paste dan pengelola kata sandi (password manager).
  - Batasi percobaan masuk yang gagal (rate-limit) dan simpan hash dengan algoritma lambat ber-salt (argon2id/bcrypt/scrypt).

Batasan: Profil terinspirasi NIST SP 800-63B-4, bukan klaim kepatuhan: penyaringan memakai kamus ringkas lokal, bukan korpus bocoran, dan ketentuan sisi sistem tidak terverifikasi dari sini.
```

Panjang saja tidak cukup: pola papan ketik yang digabungkan dari
beberapa baris/kolom juga gagal, walau panjangnya memenuhi minimum.
Contoh asli berikut diverifikasi menjalankan CLI-nya (kata sandi contoh
dummy lewat `--stdin`):

```console
$ printf 'qwertyuiopasdfg' | python3 -m ujisandi nilai --stdin --profil nist-800-63b
Skor: 1/4 — Lemah
Entropi efektif: 14.7 bit (panjang 15 karakter)
...
Pola yang terdeteksi:
  - Mengandung kata umum dari kamus kata sandi bocor; penyerang mencoba kata-kata ini paling dulu.
  - Mengandung pola papan ketik berurutan yang sangat umum dicoba.
...
Profil kebijakan terinspirasi NIST SP 800-63B-4: TIDAK LOLOS
  [lolos] panjang-minimum: panjang 15 karakter; minimum 15 untuk kata sandi faktor tunggal (SP 800-63B-4 §3.1.1.2)
  [lolos] saring-daftar-blokir: kata sandi utuh tidak ada di daftar blokir lokal (kamus ringkas; bukan korpus bocoran)
  [gagal] tanpa-pola-berulang-berurutan: berupa pengulangan, deret berurutan, atau pola papan ketik yang mudah ditebak; kategori ini termasuk yang wajib disaring
```

Kode keluarnya `1`. Jalan papan ketik lain yang sama mudahnya ditebak —
gabungan kolom `1qaz2wsx3edc4rfv`, zigzag kolom `qazwsxedcrfvtgb`, dan
baris simbol shift `!@#$%^&*()_+{}|` — juga dinilai skor rendah dan gagal
profil, sementara frasa beberapa kata yang tidak berhubungan tetap skor
4/4 dan lolos.

Jujur soal namanya: ini profil **terinspirasi** NIST, **bukan klaim
patuh NIST**. Penyaringannya memakai kamus lokal ringkas (305 kata),
bukan korpus bocoran sungguhan, dan ketentuan sisi sistem tidak bisa
diverifikasi dari satu kata sandi — keduanya dikatakan terus terang di
setiap keluaran profil. Dengan `--profil`, kode keluar `nilai` menjadi
`0` hanya bila skor minimal 3 **dan** profil lolos, `1` bila salah
satunya gagal, `2` bila masukan tidak valid (termasuk `--dengan-mfa`
atau `--konteks` tanpa `--profil`). Tanpa `--profil`, perilaku `nilai`
tidak berubah.


## Cara skor dihitung

UjiSandi memperkirakan berapa **tebakan** yang dibutuhkan penyerang yang
tahu pola-pola umum, lalu mengubahnya jadi skor 0–4 mengikuti ambang
zxcvbn:

| Skor | Label        | Perkiraan tebakan |
|------|--------------|-------------------|
| 0    | Sangat lemah | di bawah 10³      |
| 1    | Lemah        | 10³ – 10⁶         |
| 2    | Sedang       | 10⁶ – 10⁸         |
| 3    | Kuat         | 10⁸ – 10¹⁰        |
| 4    | Sangat kuat  | 10¹⁰ ke atas      |

**Entropi efektif** adalah log₂ dari perkiraan tebakan itu — bukan
entropi naif "panjang × log₂(ukuran alfabet)" yang menganggap semua
karakter acak. Kata sandi berpola dinilai dari pola termurahnya bagi
penyerang. Pola yang diperiksa:

- kata umum dari kamus ringkas 305 kata Indonesia/Inggris yang sering
  muncul di kebocoran kata sandi, termasuk variasi leet (`p@ssw0rd`),
  kapitalisasi, dan akhiran angka/tahun;
- urutan (`abcd`, `1234`, terbalik juga) dan jalan papan ketik QWERTY:
  run pada baris (`qwerty`, `asdfgh`) maupun kolom (`1qaz`, `2wsx`),
  gabungan beberapa run (`qwertyuiopasdfg`, `1qaz2wsx3edc4rfv`), walk
  zigzag antar kolom/baris bersebelahan (`qazwsxedcrfvtgb`), dan baris
  simbol shift yang dibaca sebagai tombol dasarnya (`!@#$%^&*()_+{}|`);
- pengulangan karakter dan blok (`aaaa`, `abcabc`);
- tanggal dan tahun (`17081945`, `2024`);
- info pribadi yang kamu berikan lewat `--info-pribadi`;
- bentuk frasa: beberapa kata yang tidak berhubungan dihitung dari jumlah
  dan ketidakumumannya, jadi frasa panjang dihargai sebagaimana mestinya.

**Waktu retak** dihitung untuk empat skenario dengan laju tebakan
perkiraan kasar (orde magnitudo, bukan janji):

| Skenario                          | Laju tebakan        |
|-----------------------------------|---------------------|
| Online, dibatasi rate-limit       | 100 per jam         |
| Online, tanpa rate-limit          | 10 per detik        |
| Offline, hash lambat (bcrypt/argon2) | 10⁴ per detik    |
| Offline, hash cepat (MD5/SHA-1)   | 10¹⁰ per detik      |

Pelajaran terpenting dari tabel itu: cara kata sandi **disimpan** sama
pentingnya dengan kata sandinya sendiri. Frasa skor 4 di atas bertahan
lebih dari sepuluh ribu tahun melawan hash lambat, tapi hanya sekitar
sebulan melawan hash cepat tanpa salt.

## Prinsip keamanan

- Tanpa jaringan: tidak ada satu pun panggilan network di kode ini.
- Kata sandi dibaca lewat prompt tersembunyi (`getpass`) secara bawaan,
  bukan argumen baris perintah yang tercatat di riwayat shell.
- Keluaran (teks maupun JSON) tidak pernah memuat kata sandi yang dinilai.
- Audit hash ditujukan untuk hash milikmu sendiri — misalnya memeriksa
  apakah kata sandi lama timmu mudah ditebak sebelum penyerang
  melakukannya. Kata sandi yang ditemukan audit tidak ditampilkan
  tanpa `--tampilkan` eksplisit, dan tidak pernah ditulis ke berkas:
  ekspor JSON/CSV `audit-batch` tidak memuat plaintext walau
  `--tampilkan` dipakai, dan sel CSV-nya di-escape dari
  formula-injection serta dibersihkan dari karakter kontrol, bidi, dan
  format tak terlihat (Cf, kecuali ZWNJ/ZWJ). Jalur ekspor divalidasi
  sebelum audit dan tabrakan dengan berkas masukan ditolak.

## Batasan jujur

- Kamusnya ringkas (305 kata), bukan daftar kebocoran jutaan kata sandi.
  Kata sandi yang lolos di sini bisa saja ada di daftar bocor yang lebih
  besar; skor tinggi bukan jaminan aman.
- Perkiraan tebakan dan waktu retak adalah orde magnitudo untuk membandingkan
  pilihan, bukan prediksi pasti — perangkat dan daftar kata penyerang
  berbeda-beda.
- UjiSandi menilai satu kata sandi pada satu waktu; ia tidak memeriksa
  apakah kata sandi itu sudah bocor di layanan lain (itu butuh jaringan,
  dan memang sengaja tidak dilakukan).
- Audit hash hanya sekuat wordlist dan aturan manglingnya. Kamus bawaan
  hanya 305 kata; untuk audit yang serius pakai wordlist besar milikmu
  sendiri. Hasil "tidak ditemukan" bukan jaminan aman — daftar bocor
  jutaan kata dan GPU penyerang jauh lebih kuat daripada alat ini.
- bcrypt dan argon2 tidak bisa diaudit di sini karena tidak ada di
  pustaka standar Python; penolakannya dijelaskan terus terang, bukan
  disamarkan sebagai "tidak ditemukan" — di `audit-batch` keduanya
  menjadi baris `galat` per-baris, dan batch yang semua barisnya galat
  berkode keluar `2`, bukan `0`.
- Dedup kata dasar `audit-batch` menyimpan kata unik di memori, jadi
  wordlist raksasa memakan RAM sebanding jumlah kata uniknya; dan
  `--maks-kandidat` membatasi total pemeriksaan seluruh batch, jadi
  batch besar bisa kena batas sebelum wordlist habis — itu dilaporkan
  sebagai kena batas, bukan bersih.
- Profil `nist-800-63b` terinspirasi NIST SP 800-63B-4, bukan klaim
  patuh NIST: daftar blokirnya kamus lokal ringkas, bukan korpus
  bocoran, dan ketentuan sisi sistemnya tidak terverifikasi dari sini.
- Deteksi pola papan ketik hanya untuk tata letak QWERTY dan pola yang
  dikenalnya (run baris/kolom, gabungannya, zigzag, baris simbol shift);
  tata letak lain (mis. Dvorak/AZERTY) dan jalan papan ketik yang lebih
  berliku bisa saja tidak tertangkap. Skor tetap perkiraan, bukan vonis.
- Ini bukan pengganti pengelola kata sandi. Kata sandi terkuat adalah yang
  acak, unik per akun, dan tidak perlu kamu hafal — pakai password manager
  dan verifikasi dua langkah.

## Roadmap

- [x] Day-1: mesin penilaian kekuatan (entropi efektif + deteksi pola),
      kamus kata umum Indonesia/Inggris, CLI `nilai` dengan prompt tersembunyi,
      pengenalan format hash (`kenali-hash`)
- [x] Day-2: audit hash milik sendiri melawan wordlist + aturan mangling
      (kapitalisasi, akhiran angka/tahun, leet, balik) seperti John/Hashcat
- [x] Day-3: audit batch daftar hash + profil kebijakan terinspirasi
      NIST SP 800-63B-4, ekspor laporan JSON/CSV tanpa plaintext.
      Sekalian membereskan temuan audit malam 30 Des 2026 atas rancangan
      Day-3: BOM wordlist/berkas batch yang membuat kata pertama lolos,
      dedup kata dasar dan hash identik, galat per-baris alih-alih batch
      batal, `--maks-kandidat` sebagai batas total seluruh batch,
      formula-injection CSV, dan plaintext yang tidak boleh masuk ekspor
      walau `--tampilkan` dipakai
- [x] Day-4: pengerasan, dokumentasi lengkap, rilis v0.2.0. Membereskan
      temuan audit sore 31 Des 2026 atas kode Day-3: (a) pola papan ketik
      gabungan run baris/kolom (`qwertyuiopasdfg`, `1qaz2wsx3edc4rfv`)
      yang sebelumnya Skor 4/4 + profil LOLOS kini gagal skor dan profil;
      (b) jalur ekspor divalidasi sebelum audit dimulai, jadi ekspor yang
      salah jalur tidak lagi menghilangkan hasil audit; (c) tabrakan
      jalur ekspor — JSON dan CSV ke berkas yang sama, atau ekspor
      menunjuk berkas daftar hash/wordlist masukan — ditolak kode `2`
      sebelum audit; (d) karakter format Cf (ZWSP, LRM/RLM, ALM, soft
      hyphen, bidi, BOM) dibuang dari laporan, kecuali ZWNJ/ZWJ yang
      dipertahankan sebagai pembentuk huruf sah. Sekalian membereskan
      audit pagi 1 Jan 2027: walk zigzag kolom (`qazwsxedcrfvtgb`) dan
      baris simbol shift (`!@#$%^&*()_+{}|`) yang masih lolos kini skor
      rendah + gagal profil, dan label diawali ZWJ/ZWNJ kini ter-escape
      dari formula-injection CSV. Semua contoh audit itu punya test
      regresi persisnya.

## Pengembangan

```bash
python3 -m unittest discover -s tests
```

Lisensi MIT.
