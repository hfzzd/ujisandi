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

Hanya memakai pustaka standar Python 3.9+. Tidak ada dependensi, tidak
ada jaringan.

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
- urutan (`abcd`, `1234`, terbalik juga) dan jalan papan ketik (`qwerty`,
  `1qaz2wsx`);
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
  tanpa `--tampilkan` eksplisit, dan tidak pernah ditulis ke berkas.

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
  disamarkan sebagai "tidak ditemukan".
- Ini bukan pengganti pengelola kata sandi. Kata sandi terkuat adalah yang
  acak, unik per akun, dan tidak perlu kamu hafal — pakai password manager
  dan verifikasi dua langkah.

## Roadmap

- [x] Day-1: mesin penilaian kekuatan (entropi efektif + deteksi pola),
      kamus kata umum Indonesia/Inggris, CLI `nilai` dengan prompt tersembunyi,
      pengenalan format hash (`kenali-hash`)
- [x] Day-2: audit hash milik sendiri melawan wordlist + aturan mangling
      (kapitalisasi, akhiran angka/tahun, leet, balik) seperti John/Hashcat
- [ ] Day-3: audit batch daftar hash + profil kebijakan (mis. NIST SP 800-63B),
      ekspor laporan JSON/CSV tanpa plaintext
- [ ] Day-4: pengerasan, dokumentasi lengkap, rilis v0.2.0

## Pengembangan

```bash
python3 -m unittest discover -s tests
```

Lisensi MIT.
