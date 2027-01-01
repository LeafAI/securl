# Third-party notices

- **OpenPGP.js** v6.4.0 (`internal/web/static/openpgp.min.js`) — LGPL-3.0-or-later,
  https://github.com/openpgpjs/openpgpjs. Vendored unmodified (byte-identical to the npm release; SHA-256 pinned in a test) so the securl page works without a CDN.
- **ProtonMail/go-crypto** — BSD-3-Clause. **modelcontextprotocol/go-sdk** — MIT/Apache-2.0.
  **yaml.v3** — MIT/Apache-2.0.
- **jackc/pgx** v5 (`github.com/jackc/pgx/v5`, PostgreSQL driver) — MIT, https://github.com/jackc/pgx. Also **jackc/pgpassfile**,
  **jackc/pgservicefile**, **filippo.io/edwards25519** (BSD-3-Clause), **golang.org/x/sync** (BSD-3-Clause).
- **go-sql-driver/mysql** v1.9.3 (MySQL driver) — MPL-2.0, https://github.com/go-sql-driver/mysql. Used unmodified; its source is
  available at that address, and the module is fetched, not copied into this repository.
- **rsc.io/qr** v0.2.0 (the pairing code on the terminal) — BSD-3-Clause, https://github.com/rsc/qr.
- In the Android app only (`android/`, fetched by Gradle, not copied into this repository): **Bouncy Castle** `bcpg-jdk18on` 1.87 — MIT-style
  Bouncy Castle Licence, https://www.bouncycastle.org; **AndroidX** Activity and Jetpack Compose, **Kotlin** — Apache-2.0;
  **ZXing** and **zxing-android-embedded** 4.3.0 — Apache-2.0; **JSch** (`com.github.mwiede:jsch`) 2.28.10 — BSD-3-Clause, with parts
  under the ISC licence (jBCrypt) and BSD-3-Clause (JZlib), https://github.com/mwiede/jsch.
- **coder/websocket** v1.8.17 (WebSocket client) — ISC, https://github.com/coder/websocket.
