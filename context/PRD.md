# PRD: speculum

- Status: keputusan v1 disetujui, implementasi belum dimulai.
- Tanggal: 2026-12-04
- Referensi: [SecretFinder](https://github.com/m4ll0k/SecretFinder), [LinkFinder](https://github.com/GerbenJavado/LinkFinder), `context/documentation.md`.

## 1. Tujuan

speculum memindai JavaScript dari satu URL halaman atau file lokal, lalu melaporkan secret dan endpoint dalam satu keluaran yang bisa ditelusuri. Setiap temuan menyebut file sumber, nomor baris, dan potongan konteks. Secret diberi tingkat keyakinan; endpoint disaring dari aset statis. Alat ini pasif: request hanya ke host target, tanpa validasi aktif ke provider.

Ukuran berhasil v1: fixture uji yang memuat secret dan endpoint yang diketahui terdeteksi seluruhnya, fixture bersih tidak menghasilkan temuan HIGH, keluaran `--json` valid dan bisa diparse, dan `pytest` lulus di Python 3.12 serta 3.14.

## 2. Audiens / pengguna

- Recruiter dan hiring manager yang menilai kualitas engineering lewat repo (prioritas).
- Developer dan security engineer yang memindai aplikasi miliknya sendiri.

speculum bukan alat untuk memindai situs pihak ketiga tanpa izin.

## 3. Scope v1

| Bagian | Isi |
|---|---|
| Input | URL halaman, file `.js`, atau folder lokal |
| Discovery | Semua `<script>` inline dan `src` same-host atau `*.host`; CDN pihak ketiga dilewati dan dihitung |
| Fetch | `httpx` dengan `-H/--header` berulang, `--cookie`, `-t/--timeout`, UA `speculum/<versi>`, redirect diikuti |
| Deteksi secret | Tabel pola SecretFinder (sekitar 30 provider) dengan tier HIGH/MEDIUM/LOW; LOW hanya tampil dengan `--all` |
| Deteksi endpoint | Regex LinkFinder dengan denylist aset, MIME, dan namespace; `--filter` regex untuk allowlist |
| Entropy | Opt-in `--entropy`, ambang default 3.5, token minimal 20 karakter, `data:` URI dilewati |
| Provenance | Setiap temuan membawa file sumber, baris, dan konteks |
| Keluaran | Terminal dikelompokkan per file sumber; `--json` ke stdout |
| Tes | `pytest` dengan fixture lokal, tanpa jaringan |
| CI | GitHub Actions, matriks Python 3.12 dan 3.14 |
| Dokumentasi | README bahasa Inggris untuk audiens recruiter/security, plus dokumen `context/` |

Contoh pemakaian:

```sh
speculum https://example.com
speculum ./dist --json
speculum page.html --all --entropy --filter '^/api/'
```

## 4. Stack & teknis

- Python 3.12+. Mesin pengembangan memakai 3.14.9. Lantai 3.12 dipilih agar addon mitmproxy (12.3.1) nanti tidak menaikkan lantai lagi.
- `uv` 0.13.7 untuk environment dan dependency; tanpa pipx.
- Dependency runtime: `httpx` dan `jsbeautifier`. Stdlib untuk `argparse`, `html.parser`, `json`, `re`, dan `urllib.parse`.
- Dependency tes: `pytest`.
- Struktur paket yang direncanakan:

```text
speculum/
  pyproject.toml
  src/speculum/
    __init__.py
    cli.py
    fetch.py
    discover.py
    patterns.py
    scan.py
    report.py
  tests/
    fixtures/
  context/
```

- Keluaran JSON berupa satu objek dengan daftar temuan. Field minimal tiap temuan: `type`, `name`, `severity`, `value`, `source`, `line`, `context`.
- Exit code: 0 bila pemindaian selesai, 1 bila input atau jaringan gagal. Temuan tidak mengubah exit code di v1.
- Lisensi GPL-3.0. Tabel pola SecretFinder (GPL-3.0) dipakai dengan atribusi di README dan header `patterns.py`. Regex endpoint diadaptasi dari LinkFinder (MIT) dengan atribusi.

## 5. Konten dan fixture

- Tabel regex secret disalin dari SecretFinder, lalu diberi tier. `aws_url` dan pola informational sejenis masuk LOW.
- Regex endpoint diadaptasi dari LinkFinder. Denylist default menangani `text/html`, `application/json`, ekstensi aset seperti `.png` dan `.css`, `data:`, serta namespace `w3.org`.
- Fixture sintetis, bukan secret asli. Contoh: API key palsu yang cocok pola, endpoint `/api/v1/...`, dan file terminifikasi.
- Demo README memakai fixture lokal yang sama, sehingga hasil bisa direproduksi tanpa menyentuh situs orang lain. Screenshot scan situs sendiri boleh sebagai bonus.

## 6. Keputusan terkunci

| # | Keputusan |
|---|---|
| 1 | CLI-only; inti dipisah sebagai library; addon mitmproxy masuk roadmap |
| 2 | Input URL halaman dan file/folder lokal |
| 3 | Output terminal per file sumber dan `--json`; tanpa laporan HTML |
| 4 | Satu pass untuk secret dan endpoint; setiap temuan punya provenance file, baris, konteks |
| 5 | Shannon entropy opt-in `--entropy`, ambang default 3.5, token minimal 20 karakter |
| 6 | Confidence/severity HIGH/MEDIUM/LOW dan dedupe lintas file |
| 7 | Passive only; tanpa validasi aktif temuan |
| 8 | Discovery same-host untuk script inline dan `src`; CDN pihak ketiga dilewati dan dihitung |
| 9 | Fetch memakai `-H`, `--cookie`, `-t`, UA `speculum/<versi>`, redirect; tanpa proxy dan retry |
| 10 | Tabel regex SecretFinder dibawa utuh dengan tier; LOW disembunyikan kecuali `--all` |
| 11 | Endpoint memakai denylist default dan `--filter`; endpoint lintas host tetap disimpan dengan tag host |
| 12 | Lisensi GPL-3.0 dengan atribusi SecretFinder dan LinkFinder |
| 13 | Distribusi GitHub-only `ree2507/speculum` (private), instalasi dari git; tanpa PyPI |
| 14 | Python 3.12+; CI menguji 3.12 dan 3.14 |
| 15 | README bahasa Inggris; demo memakai fixture lokal; target pengerjaan sekitar satu minggu paruh waktu |
| 16 | Source map masuk v1.1, bukan v1 |

## 7. Eksplisit DI LUAR scope v1

- Addon mitmproxy.
- Dynamic import dan crawler multi-halaman.
- Source map (v1.1).
- Laporan HTML.
- Publish PyPI.
- Proxy, retry, dan concurrency.
- Validasi aktif temuan atau request ke provider.
- Pemindaian lintas host di luar script same-host.
- UI web, database, dan state persisten.
- Update ruleset otomatis.

## 8. Rencana verifikasi

- `uv run pytest` lulus di Python 3.12 dan 3.14 melalui CI matrix.
- Tes fixture mencakup setiap tier secret, endpoint valid versus aset, denylist, `--filter`, dedupe, provenance baris, ambang entropy, dan `--all`.
- Tes CLI menjalankan server fixture lokal dan folder/file; `--json` diparse; exit code error diuji.
- Tes regresi memastikan fixture bersih tidak menghasilkan temuan HIGH.
- Pemeriksaan manual: scan `tests/fixtures`, lalu scan halaman milik sendiri; output dicatat di README.
- README diuji dari clone bersih: perintah instalasi dan contoh dapat dijalankan.

## 9. Open items

- Scaffold repo dan `pyproject.toml` belum dibuat.
- Root README bahasa Inggris belum ditulis.
- Kalibrasi ambang entropy dan tier regex menunggu fixture nyata.
- Addon mitmproxy dan source map menunggu v1.1.

## 10. Catatan pengembangan

- Shortcut: file lebih dari 1MB tidak di-beautify penuh; konten dipotong pada `;` dan `,` seperti LinkFinder. Upgrade bila ada file minified besar yang terlewat.
- Shortcut: discovery memakai `html.parser` dari stdlib, bukan lxml. Cukup untuk `<script>` dan menghindari dependency tambahan. Upgrade bila butuh parsing DOM yang lebih kompleks.
- Konsekuensi lisensi: karena tabel SecretFinder disalin, seluruh repo memakai GPL-3.0. Jangan menambahkan kode dengan lisensi yang tidak kompatibel.
- Tier regex adalah keputusan editorial. Noise dilaporkan lewat issue, bukan dengan menghapus pola diam-diam.
