# djong-saas-kit

Template starter SaaS multi-tenant full-stack tanpa dependensi eksternal yang berjalan langsung di atas API bawaan Node.js 22+ (`node:http`, `node:sqlite`, `node:crypto`, `node:test`).

Clone atau klik **Use this template** di GitHub lalu jalankan `node src/server.js` secara langsung — tanpa `npm install`, tanpa proses build, dan nol dependensi runtime (`"dependencies": {}`).

Dokumentasi bahasa Inggris: [README.md](./README.md)

## Fitur Utama

- **Persistensi SQLite Bawaan (`src/db.js`)**: Menggunakan `node:sqlite` (`DatabaseSync`) dengan mode WAL, foreign keys, dan skema untuk `users`, `workspaces`, `memberships`, `api_keys`, `subscriptions`, `webhook_events`, dan `audit_logs`.
- **Autentikasi & RBAC (`src/auth.js`)**:
  - Hashing password dengan `scrypt`, salt acak per pengguna, dan perbandingan waktu konstan
  - Token JWT HMAC-SHA256 dengan daftar pencabutan `jti` (`/api/auth/logout`)
  - Pengaturan dan verifikasi 2FA TOTP (RFC 6238)
  - Penguncian brute-force login (5 percobaan gagal -> kunci 15 menit)
  - Hierarki RBAC workspace (`owner` > `admin` > `member`)
  - API key ter-hash (`dk_live_...`, disimpan sebagai digest SHA-256)
- **Webhook Billing & Kuota Paket (`src/billing.js`)**:
  - Verifikasi tanda tangan HMAC-SHA256 waktu konstan (`stripe-signature` bertanda waktu `t=...,v1=...` atau `sha256=...`)
  - Proteksi replay/idempotency menggunakan tabel `webhook_events` (`409 Conflict` untuk event duplikat)
  - Normalisasi payload webhook untuk Stripe, Midtrans, Xendit, dan format generik
  - Batasan paket (`free`, `pro`, `enterprise`) untuk jumlah anggota dan API key aktif
- **Server MCP Bawaan (`src/mcp.js`)**:
  - Endpoint `POST /__djong/mcp` JSON-RPC 2.0 yang menyediakan tool `workspace_stats`, `audit_log_query`, dan `plan_check`
- **Dashboard UI Tanpa Dependensi (`src/ui.js`)**:
  - Antarmuka responsif tema terang/gelap dengan modal autentikasi, pemilih workspace, pengelola API key, status paket billing, dan tabel Audit Log real-time via SSE (`/__djong/live`)
  - Content-Security-Policy ketat dengan aset terpisah `/__djong/ui.css` dan `/__djong/ui.js` (tanpa inline style atau inline script)
- **Header Keamanan (`src/server.js`)**: CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, dan `Permissions-Policy`.

## Mulai Cepat

Prasyarat: Node.js 22.0.0 atau lebih baru.

```bash
git clone https://github.com/sahabatservice/djong-saas-kit.git
cd djong-saas-kit
node src/server.js
```

Buka `http://127.0.0.1:3000` di browser.

Mode pengembangan dengan auto-reload:

```bash
npm run dev
```

Jalankan rangkaian pengujian integrasi:

```bash
npm test
```

## Konfigurasi

Salin `.env.example` ke `.env` atau ekspor variabel lingkungan secara langsung:

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `PORT` | `3000` | Port HTTP server |
| `HOST` | `127.0.0.1` | Alamat bind (`0.0.0.0` di Docker) |
| `NODE_ENV` | `development` | Setel ke `production` untuk validasi secret ketat |
| `DB_PATH` | `./data/saas.sqlite` | Path file database SQLite (atau `:memory:`) |
| `DJONG_SECRET` | Sementara di dev | Wajib di produksi (minimal 16 byte acak) untuk penandatanganan JWT |
| `BILLING_WEBHOOK_SECRET` | Sementara di dev | Wajib di produksi untuk verifikasi HMAC-SHA256 webhook |
| `MCP_AUTH_TOKEN` | Kosong | Token bearer opsional untuk membatasi akses `/__djong/mcp` |

Pada mode `NODE_ENV=production`, server akan menolak untuk berjalan apabila `DJONG_SECRET` atau `BILLING_WEBHOOK_SECRET` kosong, kurang dari 16 karakter, atau menggunakan nilai placeholder.

## Deployment Docker

```bash
export DJONG_SECRET=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")
export BILLING_WEBHOOK_SECRET=$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")
docker compose up --build
```

## Integrasi dengan Ekosistem Djong

`djong-saas-kit` dapat berjalan mandiri tanpa dependensi, serta mudah diperluas menggunakan paket Djong yang sudah dipublikasikan:

- **`djongjs`**: Perluas routing di `src/server.js` dengan file-based routing, prosedur RPC, dan server islands dari DjongJS.
- **`@djong/ui`**: Ganti dashboard HTML/CSS bawaan di `src/ui.js` dengan komponen `@djong/ui` sambil mempertahankan endpoint REST dan SSE yang sama.
- **`@djong/ai-sdk`**: Hubungkan agen AI langsung ke `POST /__djong/mcp` atau bangun endpoint AI per workspace yang memanfaatkan `api_keys` dan `plan_check`.
- **`@djong/cron`**: Jadwalkan tugas berkala (seperti pembersihan `audit_logs`, sinkronisasi status langganan, atau laporan penggunaan) menggunakan lapisan `createDatabase` di `src/db.js`.

## Lisensi

MIT
