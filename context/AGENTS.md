# AGENTS.md

Aturan untuk agen yang bekerja di repo speculum.

## Baca dulu

1. `context/PRD.md` untuk tujuan, scope, dan keputusan terkunci.
2. `context/documentation.md` untuk stack dan referensi.
3. `context/workflow.md` untuk alur kerja dan gate sebelum commit.

## Batas kerja

- Implementasi hanya untuk scope v1 di PRD. Fitur di luar scope ditolak atau dicatat sebagai open item.
- Jangan menambah dependency tanpa alasan yang jelas. Stdlib dan dependency yang sudah ada diutamakan.
- Jangan mengubah keputusan terkunci di PRD tanpa persetujuan Rey.
- Alat ini pasif. Jangan menambahkan validasi aktif, request ke provider, atau pemindaian situs pihak ketiga.
- Jangan commit secret asli. Semua fixture harus sintetis.

## Konvensi

- Bahasa dokumen `context/`: Indonesia. README repo: Inggris. Komentar kode dan commit message: Inggris.
- Commit conventional: `feat:`, `fix:`, `test:`, `docs:`, `chore:`.
- Lisensi GPL-3.0. Pertahankan atribusi SecretFinder dan LinkFinder.

## Perintah

```sh
uv sync
uv run pytest
uv run speculum <target>
uv run speculum <target> --json
```

## Definisi selesai

- Perilaku baru punya tes yang gagal sebelum perubahan dan lulus sesudahnya.
- `uv run pytest` lulus.
- Keputusan yang berubah dicatat di `context/PRD.md`.
- Tidak ada fixture yang berisi secret asli.
