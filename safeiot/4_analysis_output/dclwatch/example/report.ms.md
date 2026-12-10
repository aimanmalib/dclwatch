# Dapatan DCLWatch — larian 1

19 entri OTA (rekod versi perisian yang ada otaUrl); 18 daripadanya dimuat turun dan diperiksa. Kiraan ialah entri bagi setiap label.

| Semakan | Kelas | CONFIRMED | NEEDS-REVIEW | UNVERIFIABLE | NONE-FOUND |
|---|---|---:|---:|---:|---:|
| D1 Kebolehcapaian dan pengangkutan URL OTA | mekanisme kemas kini perisian tegar yang tidak selamat | 2 | 0 | 0 | 17 |
| D2 Saiz imej berbeza daripada otaFileSize lejar | mekanisme kemas kini perisian tegar yang tidak selamat | 1 | 0 | 1 | 17 |
| D3 Cincangan imej berbeza daripada otaChecksum lejar, atau tiada checksum | mekanisme kemas kini perisian tegar yang tidak selamat | 3 | 0 | 1 | 15 |
| D4 Pengepala OTA rosak | ketidakselarasan spesifikasi–pelaksanaan | 2 | 0 | 1 | 16 |
| D5 Identiti pengepala berbeza daripada lejar | ketidakselarasan spesifikasi–pelaksanaan | 4 | 0 | 2 | 13 |
| D6 Cincangan muatan dalam pengepala berbeza daripada muatan | mekanisme kemas kini perisian tegar yang tidak selamat | 1 | 0 | 2 | 16 |
| D7 Julat versi terpakai berbeza daripada lejar | ketidakselarasan spesifikasi–pelaksanaan | 1 | 0 | 2 | 16 |
| D8 Versi ditanda tidak sah tetapi masih dihidang | mekanisme kemas kini perisian tegar yang tidak selamat | 1 | 0 | 0 | 18 |
| D9 Versi dihidang tanpa rekod pematuhan, atau dibatalkan | ketidakselarasan spesifikasi–pelaksanaan | 1 | 0 | 0 | 18 |
| D10 Kelas muatan: teks biasa, dimampat atau disulitkan | — | 0 | 0 | 12 | 7 |
| D11 Sijil atau kunci ujian CSA dalam muatan teks biasa | kelayakan tertanam atau lalai | 0 | 0 | 12 | 7 |
| D12 Kod laluan dan diskriminator ujian lalai | kelayakan tertanam atau lalai | 0 | 0 | 12 | 7 |
| D13 Versi SDK Matter / mbedTLS lama dengan CVE diketahui | kebergantungan perisian yang diketahui terdedah | 0 | 0 | 12 | 7 |

Label:

- **CONFIRMED**: Bukti langsung dan deterministik: artifak atau rekod lejar itu sendiri menunjukkan masalah.
- **NEEDS-REVIEW**: Bukti heuristik: seseorang perlu mengesahkan sama ada ia masalah sebenar.
- **UNVERIFIABLE**: Bukti tidak dapat diperoleh (muat turun gagal, format tidak dikenali, muatan disulitkan).
- **NONE-FOUND**: Semakan dijalankan dan tiada bukti masalah ditemui.

## D1 — Kebolehcapaian dan pengangkutan URL OTA

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `http_gone` | 1 |
| CONFIRMED | `plain_http` | 1 |
| NONE-FOUND | `reachable` | 17 |

Contoh (CONFIRMED): `V002-P06/s1`, `V003-P06/s1`

## D2 — Saiz imej berbeza daripada otaFileSize lejar

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `size_field_wrong` | 1 |
| NONE-FOUND | `size_equal` | 17 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V003-P03/s1`

Contoh (UNVERIFIABLE): `V003-P06/s1`

## D3 — Cincangan imej berbeza daripada otaChecksum lejar, atau tiada checksum

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `checksum_hex_not_base64` | 1 |
| CONFIRMED | `checksum_mismatch` | 1 |
| CONFIRMED | `checksum_missing` | 1 |
| NONE-FOUND | `checksum_equal` | 15 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V002-P02/s1`, `V003-P04/s1`, `V004-P03/s1`

Contoh (UNVERIFIABLE): `V003-P06/s1`

## D4 — Pengepala OTA rosak

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `not_ota_image_unknown` | 1 |
| CONFIRMED | `total_size_mismatch` | 1 |
| NONE-FOUND | `header_valid` | 16 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V002-P03/s1`, `V003-P05/s1`

Contoh (UNVERIFIABLE): `V003-P06/s1`

## D5 — Identiti pengepala berbeza daripada lejar

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `pid_mismatch` | 1 |
| CONFIRMED | `version_mismatch` | 1 |
| CONFIRMED | `version_string_mismatch` | 1 |
| CONFIRMED | `vid_is_test_vendor` | 1 |
| NONE-FOUND | `identity_equal` | 13 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V001-P02/s1`, `V003-P02/s1`, `V004-P01/s1`, `V004-P02/s1`

Contoh (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D6 — Cincangan muatan dalam pengepala berbeza daripada muatan

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `digest_mismatch` | 1 |
| NONE-FOUND | `digest_equal` | 16 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V002-P04/s1`

Contoh (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D7 — Julat versi terpakai berbeza daripada lejar

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `min_mismatch` | 1 |
| NONE-FOUND | `header_range_absent` | 1 |
| NONE-FOUND | `range_equal` | 15 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (CONFIRMED): `V002-P05/s1`

Contoh (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D8 — Versi ditanda tidak sah tetapi masih dihidang

Dapatan ini NEEDS-REVIEW sebagai risiko: sama ada peranti boleh menerima imej bergantung pada penyedia OTA.

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `invalid_served_same_artifact` | 1 |
| NONE-FOUND | `version_valid` | 18 |

Contoh (CONFIRMED): `V001-P03/s1`

## D9 — Versi dihidang tanpa rekod pematuhan, atau dibatalkan

| Label | Sebab | Entri |
|---|---|---:|
| CONFIRMED | `served_product_not_certified` | 1 |
| NONE-FOUND | `compliance_record_present` | 17 |
| NONE-FOUND | `not_served` | 1 |

Contoh (CONFIRMED): `V001-P04/s1`

## D10 — Kelas muatan: teks biasa, dimampat atau disulitkan

| Label | Sebab | Entri |
|---|---|---:|
| NONE-FOUND | `plaintext` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D11 — Sijil atau kunci ujian CSA dalam muatan teks biasa

| Label | Sebab | Entri |
|---|---|---:|
| NONE-FOUND | `no_test_credential` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D12 — Kod laluan dan diskriminator ujian lalai

| Label | Sebab | Entri |
|---|---|---:|
| NONE-FOUND | `no_default_passcode` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D13 — Versi SDK Matter / mbedTLS lama dengan CVE diketahui

| Label | Sebab | Entri |
|---|---|---:|
| NONE-FOUND | `no_version_string` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Contoh (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## Kelas muatan (D10)

| Kelas | Entri | Bahagian blok rawak (min–maks) |
|---|---:|---|
| `compressed_gzip` | 5 | 1.00–1.00 |
| `encrypted` | 5 | 1.00–1.00 |
| `plaintext` | 7 | 0.00–0.00 |

Bahagian = pecahan blok 4 KiB yang disampel pada atau melebihi ambang entropi rawak; muatan pada atau melebihi 0.9 tanpa tandatangan mampatan ialah tersulit.

Entri dinamakan dengan alias sahaja (V<vendor>-P<product>/s<n>: n-th software version of that product in this run's ledger); identiti vendor dan produk tidak diterbitkan.
