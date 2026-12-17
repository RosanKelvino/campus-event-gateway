# Laporan Praktikum Modul 6 (Pertemuan ke-12 / Lab 7)
**DevSecOps: Security Scanning Gates (Gitleaks, Trivy, SAST)**
Mata Kuliah DevOps (MK40) · S1 Teknologi Informasi · UNDIKNAS

---

## 1. Identitas Praktikan & Repositori Audit

Nama: Rosan Kelvino Andre
NIM: 42430025

### Ringkasan arsitektur pipeline

| Gate | Job | Alat | Objek yang diaudit | Ambang gagal |
|---|---|---|---|---|
| 1 | `secret-leak-gate` | Gitleaks (`fetch-depth: 0`) | Riwayat commit penuh | Ada secret terdeteksi |
| 2 | `sast-config-gate` | Trivy FS (`vuln,misconfig`) | Source, dependensi, Dockerfile | `exit-code: '1'` untuk HIGH,CRITICAL |
| 3 | `container-image-gate` | Trivy Image | Layer OS dan pustaka dalam image | `exit-code: '1'` untuk HIGH,CRITICAL |

Tidak ada `continue-on-error` di workflow. Laporan JSON dan SARIF diunggah dengan `if: always()`.

---

## 2. Analisis Konseptual DevSecOps & Troubleshooting

### 2.1 Konsep Shift-Left Security

Shift-Left memindahkan verifikasi keamanan ke tahap paling awal: saat commit dan Pull Request, bukan setelah aplikasi berjalan di produksi. Keuntungan yang terbukti pada praktikum ini:

1. **Biaya perbaikan lebih murah.** Pada Skenario B, image dengan 1.316 temuan HIGH/CRITICAL berhenti di PR dan tidak sempat masuk registry. Memperbaikinya cukup mengubah satu baris `FROM`. Di produksi, perbaikan yang sama berarti insiden, patching darurat, dan kemungkinan downtime.
2. **Secret tidak sempat tersebar.** Kunci yang sudah bocor ke riwayat Git harus dianggap terkompromi dan wajib dirotasi. Gitleaks menahannya sebelum merge, sehingga kunci tidak pernah masuk `main`.
3. **Umpan balik cepat dan otomatis.** Pengembang mengetahui pelanggaran dalam hitungan detik sampai menit, langsung pada PR yang sedang dikerjakan.
4. **Penegakan tanpa bypass.** Dengan `exit-code: '1'` dan Branch Protection, kontrol tidak bergantung pada kedisiplinan manusia.

### 2.2 Analisis Klasifikasi CVSS (HIGH vs CRITICAL)

Trivy memakai skor CVSS v3.1: **HIGH** untuk skor 7.0 sampai 8.9, **CRITICAL** untuk skor 9.0 sampai 10.0. Gate hanya menyaring dua tingkat ini.

**Hasil pemindaian `python:3.8.5-buster` (Skenario B):**

| Lapisan | Total | HIGH | CRITICAL |
|---|---|---|---|
| OS (Debian 10 "Buster") | 1.307 | 1.160 | 147 |
| Pustaka Python | 9 | 8 | 1 |
| **Gabungan** | **1.316** | **1.168** | **148** |

Contoh CVE dari log Skenario B (isi dari log Anda sendiri, lihat SC-03 dan `docs/reports/`):

| CVE | Paket | Severity | Jenis kerentanan |
|---|---|---|---|
| [ISI] | [ISI] | CRITICAL | [ISI] |
| [ISI] | [ISI] | CRITICAL | [ISI] |
| [ISI] | [ISI] | HIGH | [ISI] |

**Penyebab.** Debian 10 sudah melewati masa dukungan (end of life), sehingga paket sistemnya tidak lagi menerima patch keamanan. Python 3.8.5 juga sudah usang. Kerentanan terakumulasi pada paket inti seperti pustaka C, OpenSSL, dan zlib.

**Mitigasi melalui migrasi ke `python:3.12-slim`:**
- Basis Debian yang masih didukung dan menerima patch.
- Varian `slim` memuat jauh lebih sedikit paket, sehingga permukaan serangan mengecil.
- Ditambah `apt-get upgrade` pada Dockerfile dan penaikan `fastapi`/`starlette` ke versi yang sudah diperbaiki.

**Perbandingan sebelum dan sesudah remediasi:**

| Kondisi | Temuan HIGH/CRITICAL |
|---|---|
| Scan awal lokal (`python:3.12-slim`, dependensi sesuai modul) | 14 HIGH (11 paket OS, 3 pada `starlette 0.38.6`) |
| Setelah `apt-get upgrade` dan `fastapi==0.168.1` | **0** |
| `python:3.8.5-buster` (simulasi pelanggaran) | 1.316 |

### 2.3 Jawaban 3 Kasus Troubleshooting (Tahap 4)

**1. Peran `fetch-depth: 0`.**
`actions/checkout` secara default hanya mengambil satu commit terakhir (shallow clone). Tanpa `fetch-depth: 0`, Gitleaks tidak dapat membaca commit sebelumnya dalam satu PR. Secret yang sudah "dihapus" pada commit terbaru tetap tersimpan di objek `.git` riwayat, tetapi lolos tak terdeteksi karena riwayatnya tidak ikut diambil. `fetch-depth: 0` mengambil seluruh riwayat sehingga pemindaian menyeluruh.

**2. Kondisi `if: always()`.**
Secara default, step setelah step yang gagal akan dilewati. Karena Trivy dengan `exit-code: '1'` membuat job gagal, upload artefak dan SARIF tanpa `always()` tidak akan berjalan. Padahal laporan paling dibutuhkan justru saat pemindaian gagal, sebagai bukti audit dan bahan remediasi. Hal ini teramati langsung pada praktikum: saat build gagal, step *Upload SARIF* tetap dijalankan (hanya gagal karena berkas SARIF tidak sempat dibuat), sedangkan pada Skenario B artefak `trivy-image-audit-artifacts` tetap terunggah meski Enforce Gate merah.

**3. Pencegahan bypass dengan Branch Protection Rules.**
Pada *Settings → Branches* untuk cabang `main` dikonfigurasi:
- **Require a pull request before merging**
- **Require status checks to pass before merging**, dengan tiga check wajib (ditandai *Required*): Gate 1, Gate 2, Gate 3
- **Require branches to be up to date before merging**
- **Do not allow bypassing the above settings**, agar administrator pun tidak dapat memaksa merge

Jumlah approval disetel 0 karena praktikum dikerjakan individu (penulis PR tidak dapat menyetujui PR-nya sendiri). Pada kondisi ini push langsung ke `main` ditolak, dan tombol *Merge* terkunci selama ada gate yang merah.

---

## 3. Bukti Screenshot & Logbook Pengujian

### SC-01: Pemindaian lokal (Gitleaks & Trivy Image)

Gitleaks memindai 1 commit dan melaporkan `no leaks found`. Trivy Image pada `campus-event-gateway:v1.0.0` menampilkan 0 kerentanan setelah remediasi.

![SC-01a Gitleaks](docs/screenshots/sc01a-gitleaks.png)
![SC-01b Trivy Image](docs/screenshots/sc01b-trivy-image.png)

**Perbedaan objek `trivy fs` dan `trivy image`:** `trivy fs` memindai berkas sumber di disk (kode, `requirements.txt`, `Dockerfile`) untuk dependensi rentan dan misconfiguration sebelum image dibangun. `trivy image` memindai hasil build: paket OS di setiap layer dan pustaka Python di dalam image, sehingga mencakup CVE dari base image.

**Temuan pada scan awal dan remediasinya:** scan awal menemukan 11 HIGH pada paket OS Debian (`libc6`, `libssl3t64`, `openssl`, `libzstd1`, `passwd`, dan lainnya) serta 3 HIGH pada `starlette 0.38.6`. Remediasi: menambahkan `apt-get upgrade` pada Dockerfile dan menaikkan `fastapi`, `uvicorn`, `pydantic` ke versi terbaru (starlette ikut naik ke 1.10.0). Scan ulang menghasilkan 0 temuan.

### SC-02: Simulasi injeksi mock secret (Skenario A)

Cabang `test/mock-secret-leak`, PR #2.

**Temuan penting:** nilai `AKIA[CONTOH-AWS]` dari modul **tidak terdeteksi** (Gate 1 hijau pada PR #2) karena merupakan contoh resmi dokumentasi AWS yang masuk allowlist Gitleaks. Nilai kemudian diganti dengan kunci tiruan berformat valid `AKIA[DISAMARKAN]`, dan Gate 1 menjadi merah (exit code 1) dengan menandai baris pada `app/main.py`. Tombol Merge terkunci.

Gate 3 ikut merah pada PR yang sama. Dugaan penulis: pemindai secret bawaan Trivy ikut menandai kunci tersebut karena `app/main.py` tersalin ke dalam image (belum diverifikasi lewat log). Gate 2 tetap hijau karena hanya menjalankan pemindai `vuln,misconfig`.

**Remediasi:** karena Gitleaks memindai riwayat penuh, menghapus baris secret pada cabang yang sama tidak membuat Gate 1 hijau (commit lama masih ada di riwayat PR). PR ditutup tanpa merge dan cabang dihapus, sehingga `main` tidak pernah tercemar. Pada kasus nyata, kunci yang bocor wajib dirotasi.

![SC-02 Gitleaks blocked](docs/screenshots/sc02-tahap3-gitleaks-blocked.png)

### SC-03: Simulasi base image rentan (Skenario B)

Cabang `test/vulnerable-base-image` dengan `FROM python:3.8.5-buster`. Trivy menemukan **1.307 temuan OS (1.160 HIGH, 147 CRITICAL)** dan **9 temuan Python (8 HIGH, 1 CRITICAL)**. Step *Enforce Gate* gagal dengan exit code 1 sehingga PR diblokir, sementara laporan JSON dan SARIF tetap terunggah berkat `if: always()`.

**Penyesuaian pada cabang uji:** build awal gagal sebelum Trivy sempat berjalan karena `apt-get update` tidak kompatibel dengan repositori Debian Buster yang sudah diarsipkan, serta Python 3.8 tidak dapat memasang versi pustaka terbaru. Pada cabang uji baris `apt-get` dihapus dan `requirements.txt` dikembalikan ke `fastapi==0.115.0`, `uvicorn==0.30.6`, `pydantic==2.9.2`. Perubahan ini hanya ada di cabang uji dan tidak pernah masuk `main`. Ditambahkan juga step *Show CVE Table (report only)* (`exit-code: '0'`, hanya untuk menampilkan tabel; gerbang sebenarnya tetap step Enforce dengan `exit-code: '1'`).

![SC-03 Trivy CVE aborted](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png)

### SC-04: Remediasi, seluruh gate kembali hijau

Cabang remediasi dibuat dari `main` (Dockerfile `python:3.12-slim` dan dependensi yang sudah diperbaiki). Ketiga gate hijau dan artefak `trivy-image-audit-artifacts` (`trivy-image-report.json` dan `.sarif`) terunggah.

![SC-04 Remediated passed](docs/screenshots/sc04-tahap3-remediated-passed.png)

### SC-05: Studi kasus mandiri (custom rule Gitleaks & Semgrep)

Latihan mandiri **belum dikerjakan** pada laporan ini.

### Artefak laporan pemindaian

| Berkas | Keterangan |
|---|---|
| `docs/reports/trivy-image-report-remediated.json` | Laporan JSON Trivy Image, kondisi hijau (setelah remediasi) |
| `docs/reports/trivy-image-report-remediated.sarif` | Laporan SARIF kondisi yang sama |
| `docs/reports/trivy-image-report-vulnerable.json` | Laporan JSON Trivy Image pada `python:3.8.5-buster` |
| `docs/reports/trivy-image-report-vulnerable.sarif` | Laporan SARIF kondisi rentan |


---

## 4. Catatan Teknis & Temuan Tambahan

1. **Tag `trivy-action@0.28.0` pada modul sudah tidak tersedia.** Tag lama `trivy-action` dihapus setelah insiden supply chain pada ekosistem Trivy, dan hanya `0.35.0` yang tetap utuh serta aman. Workflow dipindah ke `aquasecurity/trivy-action@0.35.0`. Insiden ini menunjukkan bahwa alat keamanan pun dapat menjadi vektor serangan, dan versi action perlu di-pin.
2. **YAML pada modul terpotong** (Gate 3 tidak tertulis dan ada typo `upload artifact`). Gate 3 dilengkapi dan dikoreksi menjadi `actions/upload-artifact@v4`.
3. **Gitleaks gagal pada push pertama** (`partial scan`, `0 bytes`, exit code 1) karena rentang commit memuat root commit yang tidak punya induk. Push berikutnya berjalan normal. Hasil "no leaks found" dari partial scan tidak valid sebagai bukti.
4. **Gitleaks lokal pada `/mnt/c/...` (WSL)** awalnya melaporkan `0 commits scanned` akibat masalah *dubious ownership*. Diatasi dengan `git config --global --add safe.directory /repo` di dalam container.
5. **Dockerfile pada modul** ditambah `apt-get update && apt-get upgrade -y` karena image dasar saat ini masih membawa paket OS dengan CVE HIGH yang sudah memiliki perbaikan.
