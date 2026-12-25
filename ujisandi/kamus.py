"""Kamus kata yang paling sering muncul di kata sandi bocor.

Urutan kira-kira dari yang paling sering: peringkat (indeks) dipakai mesin
penilaian untuk memperkirakan berapa tebakan yang dibutuhkan penyerang
yang mencoba kata kamus lebih dulu. Daftar ini sengaja ringkas dan lokal —
kata Indonesia, nama kota, klub bola, dan kata sandi klasik global —
karena justru kata-kata inilah yang dicoba pertama terhadap pengguna
Indonesia. Bukan pengganti wordlist raksasa untuk audit hash (Day-2).
"""

KATA_UMUM = (
    # Kata sandi klasik global
    "password", "123456", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "football", "monkey", "letmein", "dragon",
    "master", "sunshine", "iloveyou", "princess", "admin", "welcome",
    "shadow", "superman", "michael", "ninja", "mustang", "charlie",
    "jordan", "taylor", "computer", "michelle", "jessica", "pepper",
    "1234567890", "123123", "111111", "654321", "7777777", "121212",
    "000000", "qwerty123", "zxcvbnm", "asdfgh", "1q2w3e", "1q2w3e4r",
    "qazwsx", "starwars", "pokemon", "naruto", "lol123", "password1",
    "secret", "killer", "george", "charlie", "andrew", "joshua",
    "daniel", "matthew", "robert", "thomas", "hockey", "ranger",
    "buster", "soccer", "hockey", "killer", "george", "crazy",
    "pepper", "ginger", "marlboro", "diamond", "golden", "silver",
    "bronze", "copper", "iron", "steel", "happy", "summer", "winter",
    "spring", "autumn", "orange", "banana", "apple", "mango",
    "strawberry", "chocolate", "coffee", "cookie", "cheese", "chicken",
    # Kata Indonesia yang sangat umum
    "sayang", "cinta", "bismillah", "indonesia", "jakarta", "bandung",
    "surabaya", "medan", "semarang", "makassar", "palembang", "depok",
    "bogor", "bekasi", "tangerang", "yogyakarta", "jogja", "solo",
    "malang", "garuda", "merdeka", "pancasila", "nusantara", "bintang",
    "bulan", "matahari", "langit", "bumi", "laut", "gunung", "sungai",
    "hujan", "angin", "api", "air", "tanah", "kayu", "batu",
    "kucing", "anjing", "burung", "ikan", "kuda", "sapi", "ayam",
    "bebek", "kelinci", "harimau", "singa", "gajah", "ular", "naga",
    "mawar", "melati", "anggrek", "tulip", "sakura", "kenanga",
    "bahagia", "senang", "gembira", "semangat", "sukses", "berhasil",
    "kaya", "jaya", "makmur", "sejahtera", "damai", "tenang", "aman",
    "kuat", "hebat", "keren", "cantik", "ganteng", "manis", "indah",
    "putih", "hitam", "merah", "biru", "hijau", "kuning", "ungu",
    "keluarga", "sahabat", "teman", "ibu", "ayah", "bunda", "papa",
    "mama", "kakak", "adik", "anak", "istri", "suami", "pacar",
    "sekolah", "kampus", "kuliah", "mahasiswa", "guru", "dosen",
    "kerja", "kantor", "usaha", "bisnis", "uang", "duit", "rezeki",
    "allah", "tuhan", "yesus", "muhammad", "ahmad", "budi", "agus",
    "siti", "dewi", "rina", "andi", "bambang", "joko", "slamet",
    "persib", "persija", "arema", "persebaya", "bobotoh", "jakmania",
    "manchester", "arsenal", "chelsea", "liverpool", "barcelona",
    "madrid", "juventus", "milan", "bayern", "united", "city",
    "motor", "mobil", "sepeda", "honda", "yamaha", "suzuki",
    "samsung", "xiaomi", "iphone", "android", "laptop", "komputer",
    "internet", "online", "digital", "teknologi", "sistem", "data",
    "rahasia", "pribadi", "bebas", "merdeka", "juang", "pahlawan",
    "raja", "ratu", "putri", "pangeran", "ksatria", "pendekar",
    "kopi", "teh", "susu", "nasi", "roti", "mie", "bakso", "sate",
    "rendang", "soto", "gado", "pecel", "rawon", "pempek", "martabak",
    "pagi", "siang", "sore", "malam", "hari", "minggu", "bulan",
    "tahun", "waktu", "selamanya", "abadi", "kekal", "cahaya",
    "sinar", "terang", "gelap", "bayangan", "mimpi", "harapan",
    "doa", "berkah", "rahmat", "syukur", "ikhlas", "sabar", "tawakal",
)

# Peringkat 1 = paling dulu dicoba penyerang. Duplikat di daftar di atas
# (sengaja, meniru kemunculan di banyak daftar bocor) hanya dihitung sekali.
PERINGKAT = {}
for _kata in KATA_UMUM:
    if _kata not in PERINGKAT:
        PERINGKAT[_kata] = len(PERINGKAT) + 1
