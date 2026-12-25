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

## Roadmap

- [x] Day-1: mesin penilaian kekuatan (entropi efektif + deteksi pola),
      kamus kata umum Indonesia/Inggris, CLI `nilai` dengan prompt tersembunyi,
      pengenalan format hash (`kenali-hash`)
- [ ] Day-2: audit hash milik sendiri melawan wordlist + aturan mangling
      (kapitalisasi, akhiran angka/tahun, leet, balik) seperti John/Hashcat
- [ ] Day-3: audit batch daftar hash + profil kebijakan (mis. NIST SP 800-63B),
      ekspor laporan JSON/CSV tanpa plaintext
- [ ] Day-4: pengerasan, dokumentasi lengkap, rilis v0.2.0

## Cara pakai (Day-1)

```bash
python3 -m ujisandi nilai            # prompt tersembunyi, tidak terlihat di layar
python3 -m ujisandi nilai --json     # keluaran JSON (tanpa kata sandinya)
python3 -m ujisandi kenali-hash 5d41402abc4b2a76b9719d911017c592
```

Kode keluar `nilai`: `0` bila skor minimal 3 (kuat), `1` bila lebih lemah,
`2` bila masukan tidak valid.

## Prinsip keamanan

- Tanpa jaringan: tidak ada satu pun panggilan network di kode ini.
- Kata sandi dibaca lewat prompt tersembunyi (`getpass`) secara bawaan,
  bukan argumen baris perintah yang tercatat di riwayat shell.
- Keluaran (teks maupun JSON) tidak pernah memuat kata sandi yang dinilai.
- Alat audit hash (Day-2 dst.) ditujukan untuk hash milikmu sendiri —
  misalnya memeriksa apakah kata sandi lama timmu mudah ditebak sebelum
  penyerang melakukannya.

Lisensi MIT.
