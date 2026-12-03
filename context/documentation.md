# Tech Stack & Referensi Dokumentasi

Dokumen ini berisi daftar *tech stack*, kegunaan tiap komponen, serta tautan dokumentasi resmi sebagai acuan pengembangan proyek **speculum**.

## Tech Stack & Kegunaan

* **Python 3.12+**
  * **Kegunaan:** Bahasa utama untuk logika pemindaian (*regex* & kalkulasi *Shannon entropy*) serta struktur data proyek.
  * **Dokumentasi:** https://docs.python.org/3/
* **httpx**
  * **Kegunaan:** Mengunduh berkas JavaScript dari URL target pada mode CLI dengan dukungan *timeout* dan *redirect*.
  * **Dokumentasi:** https://www.python-httpx.org/
* **jsbeautifier**
  * **Kegunaan:** Merapikan kode JavaScript yang di-*minify* (satu baris) agar lebih mudah dibaca dan dipindai secara akurat.
  * **Dokumentasi:** https://github.com/beautifier/js-beautifier
* **mitmproxy**
  * **Kegunaan:** Kerangka *proxy* untuk menjalankan skrip pemindai sebagai *add-on* pasif secara *real-time* saat *browsing*.
  * **Dokumentasi:** https://docs.mitmproxy.org/stable/addons-overview/
* **pytest**
  * **Kegunaan:** Menjalankan pengujian otomatis terhadap sampel kode JavaScript lokal untuk memvalidasi akurasi deteksi.
  * **Dokumentasi:** https://docs.pytest.org/

## Referensi Pola & Proyek Terdahulu

* **SecretFinder (`m4ll0k/SecretFinder`):** Referensi pola *Regular Expression* untuk mendeteksi *API key* dan *token* umum.
  * **Repositori:** https://github.com/m4ll0k/SecretFinder
* **LinkFinder (`GerbenJavado/LinkFinder`):** Referensi pola ekstraksi *endpoint* dan jalur URL tersembunyi di dalam berkas JavaScript.
  * **Repositori:** https://github.com/GerbenJavado/LinkFinder