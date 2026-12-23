# Riset teknik XSS — jlajara.gitlab.io → xss.js

Tanggal riset: 2026-12-23. Sumber dibaca langsung (materi edukasi publik); tidak ada situs yang discan/diserang.
Catatan pemetaan: tidak ada `src/payloads.js` di repo — library fixture hidup di `contextFixtures()` dalam
`src/browser-verify.js`; deteksi statis di `src/dom.js`, `src/context.js`, `src/filters.js`, `src/js-mining.js`,
`src/injection/*`; orkestrasi di `src/scanner.js`. Semua pola di bawah ditulis sebagai fixture inert-marker
(flag `window.__xssExec.push(marker)`), bukan payload serangan.

Status saat riset: v3.12.42 ter-push; perbaikan v3.12.43 (sitemap/XML skip, path fixtures, coverage) sedang
dikerjakan paralel dan sudah terlihat sebagian di working tree (`pathFixtureUrls`, `buildPlanParams`,
`detectBlockers`). Pemetaan di bawah terhadap kondisi itu.

---

## 1. XSS-Google-Game (Challenge 1–6)

### Challenge 1 — Hello, world of XSS (reflected, HTML text context)
- **Teknik inti:** enumerasi refleksi parameter; uji karakter `<` — bila di-encode (`&lt;`) di satu bentuk tapi
  lolos saat diikuti nama tag (`<script`), filter-nya selektif, bukan encoding menyeluruh. Konteks: HTML text.
- **Pola fixture:** probe bertahap `<`, `<x`, `<svg …flag…>`; bandingkan encoding per bentuk (differential).
- **Filter yang dilewati:** encoding parsial yang hanya menangkap `<` telanjang.
- **Pemetaan:** SUDAH ADA — reflection gate + `encodingDifferential` (`src/evidence.js`, dipakai scanner),
  fixture `html`/`waf-case-slash` di `contextFixtures`. Differential per-bentuk (`<` vs `<tag`) belum eksplisit
  sebagai sinyal "filter selektif" di evidence — kecil, opsional.

### Challenge 2 — Persistence is key (stored, `<script>` diblokir)
- **Teknik inti:** stored XSS; tag `script` disaring, jadi ganti vektor event-handler: `img onerror`,
  `svg onload`, `input autofocus onfocus`, `video><source onerror`, `marquee onstart`.
- **Konteks:** HTML text di permukaan render tersimpan (chat/komentar), semua pengunjung kena.
- **Pola fixture:** `<img src=x onerror=FLAG>`, `<svg onload=FLAG>`, `<input autofocus onfocus=FLAG>`,
  `<video><source onerror=FLAG>`, `<marquee onstart=FLAG>`.
- **Filter yang dilewati:** blacklist tag `script` saja.
- **Pemetaan:** SUDAH ADA — semua vektor itu ada di `tagEvents` (`browser-verify.js`); stored flow ada
  (`submitForms`, blind collector lokal 127.0.0.1, `src/blind.js`). Catatan: stored CONFIRMED butuh revisit
  permukaan render; bila render di halaman lain yang tidak tercrawl, tetap POTENTIAL — sudah jujur di evidence.

### Challenge 3 — That sinking feeling… (DOM, fragment → atribut img)
- **Teknik inti:** source `location.hash` dirakit string ke `innerHTML`:
  `"<img src='/static/cloud" + num + ".jpg' />"`. Quote ganda di-encode, quote tunggal tidak → breakout atribut
  single-quoted: `#4' onerror='FLAG`. Pelajaran: baca kode perakit sink, sesuaikan quote breakout dengan quote
  yang dipakai template.
- **Konteks:** DOM source fragment → sink innerHTML, konteks atribut single-quote.
- **Pola fixture:** fragment `x' onerror='FLAG`, varian `x" onerror="FLAG`, dan tanpa quote bila atribut unquoted.
- **Filter yang dilewati:** encoding `"` saja; parseInt yang ternyata tidak memvalidasi sisa string.
- **Pemetaan:** SEBAGIAN — DOM fragment test ada (`browser-verify.js` blok DOM XSS) tapi probe-nya satu
  `execProbe` markup utuh; belum ada fixture breakout-atribut khusus fragment (`' onerror='FLAG`) untuk kasus
  template string perakit atribut. `pathFixtureUrls` punya varian `///'-probe-'` dan `#/'-probe-'` tapi probe-nya
  markup, bukan attribute-breakout. **Layak ditambah (prioritas tinggi):** fragment attribute-breakout fixtures
  single/double/unquoted.

### Challenge 4 — Context matters (event-handler attribute, JS string context)
- **Teknik inti:** refleksi masuk ke `onload="startTimer('INPUT')"` — konteks JS string di dalam atribut.
  Tutup string+fungsi, sambung ekspresi dengan koma, manfaatkan sisa `')`:
  `1000'),FLAG('x` → `startTimer('1000'),FLAG('x');`. Pelajaran: fixture harus sadar konteks persis
  (bukan cuma "script-string"), termasuk menyerap ekor sintaks yang sudah ada.
- **Konteks:** event-handler attribute → JS single-quoted string argument.
- **Pola fixture:** `');FLAG;//`, `'),FLAG('`, `'-FLAG-'`, `'+FLAG+'` (operator/concatenation tanpa menutup
  kurung), varian double-quote dan template literal.
- **Filter yang dilewati:** encoding HTML di permukaan lain (div) memberi rasa aman palsu; konteks atribut tidak di-encode.
- **Pemetaan:** SEBAGIAN — `script-string-single/double/template` ada (`';FLAG;//`), tapi pola koma-penyerap-ekor
  `'),FLAG('` dan operator `'-FLAG-'` / `'+FLAG+'` belum ada. `src/context.js` sudah mengklasifikasi
  `event-handler-attribute`. **Layak ditambah (prioritas tinggi):** 3–4 fixture JS-expression-context itu;
  murah dan menutup kelas context-matters yang umum di aplikasi nyata (inline handler + parameter).

### Challenge 5 — Breaking protocol (next= → javascript: URI)
- **Teknik inti:** parameter redirect (`next`) yang akhirnya jadi navigasi/klik; skema `javascript:` mengubah
  open-redirect menjadi XSS saat user klik Next. Tanpa injeksi elemen DOM baru.
- **Konteks:** URL/redirect parameter → href/location sink.
- **Pola fixture:** `javascript:FLAG`, varian case/tab-entity (`jav&#x09;ascript:`), `data:text/html,…`.
- **Filter yang dilewati:** validasi redirect yang hanya cek "ada nilai", tanpa allowlist skema.
- **Pemetaan:** SEBAGIAN — fixture `attribute-url` (`javascript:FLAG`, click) dan `thm-tab-evasion` ada;
  open-redirect chain di scanner hanya membuktikan Location header ke host eksternal, belum menguji
  `next=javascript:FLAG` yang butuh interaksi klik di halaman perantara (form signup). **Layak ditambah
  (prioritas sedang):** untuk parameter redirect-ish, fixture skema `javascript:`/`data:` + klik elemen
  navigasi di Chromium; klasifikasikan terpisah dari open redirect biasa.

### Challenge 6 — Follow the rabbit (fragment → script src, filter ^https?://)
- **Teknik inti:** fragment dimuat sebagai URL script eksternal; filter regex case-sensitive `^https?://`
  dilewati variasi kapital `Https://`, dan skema `data:text/plain,FLAG` / `data:text/html;base64,…` tidak
  menyentuh filter sama sekali.
- **Konteks:** DOM source fragment → sink `script.src` (gadget loader).
- **Pola fixture:** `#data:text/plain,FLAG`, `#data:text/html;base64,<FLAG>`, `#Https://127.0.0.1:<collector>/x.js`
  (hanya collector lokal), `#//127.0.0.1:<collector>/x.js` protocol-relative.
- **Filter yang dilewati:** blacklist skema case-sensitive, tanpa allowlist.
- **Pemetaan:** BELUM ADA sebagai fixture aktif — `src/dom.js` menandai `element.src/href assignment` sebagai
  sink dan `location.hash` sebagai source, jadi kandidatnya terdeteksi statis, tapi tidak ada eksekusi
  fragment→script-src dengan data: URI. **Layak ditambah (prioritas sedang-tinggi):** fixture fragment
  data:-URI + case-variant skema; bukti eksekusi tetap flag lokal, tanpa memuat script eksternal sungguhan
  (data: URI cukup, collector 127.0.0.1 untuk varian http).

---

## 2. js-recon — analisis jaringan internal lewat XSS

- **Teknik inti:** bukan teknik injeksi, tapi dampak lanjutan XSS: dari browser korban, timing perubahan
  `readyState` WebSocket/XHR membedakan port open/closed/filtered (open <100ms, closed ~1000ms, filtered
  >3000ms), lalu horizontal scan subnet, deteksi IP privat via router `.1`, dan eksfiltrasi hasil.
- **Konteks:** post-XSS impact; CORS + WebSocket sebagai oracle timing; browser memblokir port well-known.
- **Pola fixture:** tidak ada — ini bukan fixture deteksi.
- **Pemetaan:** SENGAJA TIDAK DITERAPKAN sebagai fitur scan. Memindai LAN korban dari browser bukan fungsi
  scanner authorized-target; di luar scope dan berbahaya. Yang layak diambil hanya sisi defensif/klasifikasi:
  (a) severity rationale — XSS CONFIRMED di origin terautentikasi = potensi pivot intranet, sebut di Impact;
  (b) deteksi statis pola js-recon-like di JS target (loop WebSocket ke range privat) sebagai INFO.
  `src/ws-check.js` sudah menangani sisi WebSocket target. Prioritas rendah, dokumentasi saja.

---

## 3. XSS_20_characters — payload pendek + Unicode compatibility

- **Teknik inti:** batas panjang input (20 char). Payload eksekusi terpendek `<svg/onload=FLAG``>`
  (tagged template tanpa kurung). Untuk dampak penuh perlu muat script eksternal
  `<script src=//host>` — domain pendek mahal/langka, jadi dipakai karakter kompatibilitas Unicode yang
  terdekomposisi browser/IDNA menjadi dua-tiga huruf: `ﬀ`→ff, `℠`→sm, `㏛`→sr, `ﬆ`→st, `㎭`→rad, `℡`→tel.
  Satu karakter input = 2–3 karakter domain efektif. Redirect harus server-side + sertifikat valid agar
  tidak kena cert mismatch di HTTPS.
- **Konteks:** HTML text dengan length limit; normalisasi Unicode di URL host.
- **Pola fixture:** kelas fixture "short": `<svg/onload=FLAG``>`, `<svg onload=FLAG>`, `<details open ontoggle=FLAG>`
  dipangkas; deteksi length-limit dari atribut `maxlength`/truncation refleksi, lalu prioritaskan fixture
  terpendek yang muat. Varian host Unicode hanya relevan untuk collector lokal — tidak perlu domain sungguhan:
  cukup uji apakah refleksi mempertahankan karakter kompatibilitas apa adanya.
- **Filter yang dilewati:** length limit; asumsi 1 karakter = 1 huruf domain.
- **Pemetaan:** SEBAGIAN — `thm-tiny` (`<svg onload=FLAG>`) ada, tapi flag xss.js panjang
  (`window.__xssExec=…push('marker')`) membuat semua fixture jauh di atas 20 char; tidak ada mode flag pendek
  (mis. `__x=1` + observasi perubahan, atau tagged-template `FLAG```), tidak ada deteksi maxlength/truncation,
  tidak ada fixture Unicode-compatibility. **Layak ditambah (prioritas sedang):** short-flag variant +
  urutkan fixture berdasarkan panjang saat truncation terdeteksi; catat maxlength form di inventory
  (`src/inputs.js`).

---

## 4. XSS_tag_event_analyzer — fuzz tag/event yang lolos filter

- **Teknik inti:** metodologi, bukan satu payload. Bila blacklist menyaring sebagian tag/event:
  1) fuzz daftar tag setelah `<` (`<§tag§`) → tag yang tidak 403;
  2) fuzz daftar event setelah tag valid (`<b §event§`) → event yang lolos;
  3) iriskan dengan database kombinasi tag×event yang benar-benar valid di browser (cheat sheet PortSwigger)
     + kompatibilitas browser; 4) uji kombinasi hasil irisan.
  Contoh hasil: tag `b/blink/details/marquee/blockquote` × event `oncontextmenu/onmouseout` valid,
  sedangkan `onhashchange/onpopstate` lolos filter tapi tidak valid di tag itu.
- **Konteks:** HTML text dengan blacklist tag/event; event interaksi (contextmenu/mouseout) butuh dispatch.
- **Pola fixture:** `<TAG EVENT=FLAG>teks</TAG>` hanya untuk pasangan valid; event interaksi didispatch
  sintetis di Chromium (contextmenu, mouseover/mouseout, click, hashchange, popstate).
- **Filter yang dilewati:** blacklist parsial tag/event (mis. `img`/`onerror` diblokir, sisanya lolos).
- **Pemetaan:** SEBAGIAN — `tagEvents` statis ±33 pasangan auto-fire ada, tapi: (a) tidak adaptif — tidak ada
  tahap fuzz "tag/event mana yang lolos filter target ini" lalu memilih kombinasi; semua fixture ditembakkan
  ke semua target; (b) pasangan interaksi (`b oncontextmenu`, `blockquote onmouseout`, `details ontoggle`
  tanpa open) tidak ada dan dispatch interaksi di `browser-verify.js` hanya klik `a[href^=javascript:]`.
  **Layak ditambah (prioritas tinggi):** adaptive stage — probe murah per tag/event (refleksi 200 vs 403/encode),
  bangun daftar lolos, generate fixture hanya dari pasangan valid, dispatch event interaksi. Ini langsung
  menjawab keluhan "hanya berfungsi di training site": di situs nyata dengan WAF/blacklist, fixture generik
  mati semua, sedangkan kombinasi yang lolos filter spesifik target tidak pernah dicoba.

---

## 5. Javascript_Hoisting_in_XSS_Scenarios

- **Teknik inti:** refleksi di dalam `<script>` setelah pemanggilan fungsi/variabel yang tidak terdefinisi
  (script eksternal mati/typo) — error ReferenceError membunuh payload biasa. Hoisting menyelamatkan:
  deklarasi `function nama(){}` yang diinjeksi SETELAH pemanggilan tetap ter-hoist, jadi pemanggilan tidak
  error dan ekspresi payload dievaluasi. Aturan: pakai `var` bukan `let/const` (TDZ), untuk `new X()` deklarasikan
  `function X(){}` bukan `class X` (class TDZ), property accessor `obj.prop('…')` tetap bisa karena argumen
  dievaluasi sebelum cek callable — cukup hoist `function obj(){}`.
- **Konteks:** script context, JS string argument dari fungsi tak terdefinisi.
- **Pola fixture:** `'-FLAG-'` gagal ReferenceError → varian `'-FLAG-'));function <namaFungsi>(a,b){return 1}//`,
  `');function <namaFungsi>(){};FLAG;//`, untuk `new X`: `;function X(){return 1};FLAG`, property:
  `'-FLAG));function <obj>(){}//`. Nama fungsi/objek diambil dari kode halaman di sekitar refleksi.
- **Filter yang dilewati:** bukan filter — asumsi "kode error = tidak exploitable".
- **Pemetaan:** BELUM ADA. `contextFixtures` punya script-string breakout, tapi tidak ada fixture hoisting dan
  tidak ada ekstraksi nama callee tak terdefinisi dari konteks refleksi (`src/context.js` mengklasifikasi
  konteks, tidak mengambil identifier pemanggil). Sinyal pemicu murah: console `ReferenceError: X is not defined`
  saat fixture script-string jalan — `browser-verify.js` sudah menangkap pageErrors. **Layak ditambah
  (prioritas sedang-tinggi):** bila pageError ReferenceError menyebut identifier, generate fixture hoisting
  dengan nama itu dan uji ulang. Kelas bug nyata di aplikasi legacy dengan script eksternal mati.

---

## Ringkasan: yang BELUM ada di xss.js, urut prioritas

1. **Adaptive tag/event analyzer** (§4) — fuzz tag & event yang lolos filter target, iriskan pasangan valid,
   dispatch event interaksi (contextmenu/mouseout/hashchange/popstate). Dampak terbesar untuk situs nyata
   ber-WAF/blacklist. Modul: `browser-verify.js` (+ daftar pasangan valid), pemicu dari respons 403/encode.
2. **JS-expression-context fixtures** (Challenge 4) — `'),FLAG('`, `'-FLAG-'`, `'+FLAG+'` untuk inline handler /
   script string argument. Murah, langsung di `contextFixtures`.
3. **Fragment attribute-breakout fixtures** (Challenge 3) — `' onerror='FLAG` / `" onerror="FLAG` di fragment
   untuk template perakit atribut. Modul: blok DOM XSS `browser-verify.js`.
4. **Hoisting fixtures** (§5) — dipicu ReferenceError identifier dari pageErrors; deklarasi `function`/`var`
   penyelamat. Modul: `browser-verify.js` + ekstraksi identifier.
5. **Fragment → script-src gadget fixtures** (Challenge 6) — `#data:text/plain,FLAG`, base64, case-variant
   skema. Tanpa script eksternal sungguhan.
6. **Redirect-param javascript:/data: + klik** (Challenge 5) — pisahkan dari open-redirect Location-header.
7. **Short-fixture mode** (§3) — flag pendek, deteksi maxlength/truncation, urut fixture per panjang;
   Unicode-compatibility cukup dicatat sebagai observasi refleksi.
8. **js-recon** (§2) — tidak diterapkan sebagai scan LAN korban; hanya rationale Impact + deteksi statis INFO.

Sudah tercakup dan tidak perlu ditambah: reflected differential dasar (Ch.1), vektor stored non-script
(Ch.2), `javascript:`/`data:` fixture klik dasar, mXSS/polyglot/WAF mutation/encoding variants,
DOM source/sink statis, js-mining endpoint/param/secret, subdomain recon.
