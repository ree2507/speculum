# Workflow pengembangan speculum

Satu item PRD = satu branch = satu PR. Branch dari `main` terbaru; jangan bekerja langsung di `main`.

## Tahapan

1. Pilih satu item dari scope PRD yang belum selesai.
2. Buat branch `feat/<slug>` atau `fix/<slug>`.
3. Tulis fixture dan tes yang gagal lebih dulu. Fixture sintetis, tanpa jaringan.
4. Implementasi perubahan terkecil yang membuat tes lulus.
5. Jalankan `uv run pytest`. Untuk perubahan CLI, jalankan juga scan fixture secara manual dan catat output.
6. Perbarui `context/PRD.md` hanya jika ada keputusan yang berubah.
7. Commit dengan conventional message, push, lalu buka PR.
8. Tunggu CI hijau di Python 3.12 dan 3.14. Merge setelah review.

## Gate sebelum commit

- [ ] Tes baru gagal di kode sebelum perubahan dan lulus sesudahnya.
- [ ] `uv run pytest` lulus tanpa error.
- [ ] Tidak ada secret asli di fixture, output, atau log.
- [ ] Perubahan hanya menyentuh file yang diperlukan.
- [ ] Atribusi lisensi tetap ada.
- [ ] `--json` tetap valid bila format keluaran berubah.

## Etika dan keamanan

- Scan hanya file/folder milik sendiri, fixture lokal, atau situs yang diizinkan.
- Tanpa validasi aktif temuan.
- Laporkan bug keamanan lewat kanal privat, bukan issue publik.

## Rilis

v1 tidak dipublish ke PyPI. Instalasi dari GitHub: `uv tool install git+https://github.com/ree2507/speculum`. Rilis v1 ditandai tag setelah CI hijau.
