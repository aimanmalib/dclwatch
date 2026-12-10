# DCLWatch findings — run 1

19 OTA entries (software-version records with an otaUrl); 18 of them were downloaded and inspected. Counts are entries per label.

| Check | Class | CONFIRMED | NEEDS-REVIEW | UNVERIFIABLE | NONE-FOUND |
|---|---|---:|---:|---:|---:|
| D1 OTA URL reachability and transport | insecure firmware update mechanisms | 2 | 0 | 0 | 17 |
| D2 Image size differs from ledger otaFileSize | insecure firmware update mechanisms | 1 | 0 | 1 | 17 |
| D3 Image digest differs from ledger otaChecksum, or checksum missing | insecure firmware update mechanisms | 3 | 0 | 1 | 15 |
| D4 Malformed OTA header | specification–implementation inconsistencies | 2 | 0 | 1 | 16 |
| D5 Header identity differs from ledger | specification–implementation inconsistencies | 4 | 0 | 2 | 13 |
| D6 Header payload digest differs from payload | insecure firmware update mechanisms | 1 | 0 | 2 | 16 |
| D7 Applicable version range differs from ledger | specification–implementation inconsistencies | 1 | 0 | 2 | 16 |
| D8 Version marked invalid but still served | insecure firmware update mechanisms | 1 | 0 | 0 | 18 |
| D9 Served version without compliance record, or revoked | specification–implementation inconsistencies | 1 | 0 | 0 | 18 |
| D10 Payload class: plaintext, compressed or encrypted | — | 0 | 0 | 12 | 7 |
| D11 CSA test certificate or key in plaintext payload | hard-coded or default credentials | 0 | 0 | 12 | 7 |
| D12 Default test passcode and discriminator | hard-coded or default credentials | 0 | 0 | 12 | 7 |
| D13 Old Matter SDK / mbedTLS version with known CVEs | known vulnerable software dependencies | 0 | 0 | 12 | 7 |

Labels:

- **CONFIRMED**: Direct, deterministic evidence: the artifact or ledger record itself shows the problem.
- **NEEDS-REVIEW**: Heuristic evidence: a person has to confirm whether it is a real problem.
- **UNVERIFIABLE**: The evidence cannot be obtained (download failed, unknown format, encrypted payload).
- **NONE-FOUND**: The check ran and found no evidence of the problem.

## D1 — OTA URL reachability and transport

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `http_gone` | 1 |
| CONFIRMED | `plain_http` | 1 |
| NONE-FOUND | `reachable` | 17 |

Examples (CONFIRMED): `V002-P06/s1`, `V003-P06/s1`

## D2 — Image size differs from ledger otaFileSize

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `size_field_wrong` | 1 |
| NONE-FOUND | `size_equal` | 17 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V003-P03/s1`

Examples (UNVERIFIABLE): `V003-P06/s1`

## D3 — Image digest differs from ledger otaChecksum, or checksum missing

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `checksum_hex_not_base64` | 1 |
| CONFIRMED | `checksum_mismatch` | 1 |
| CONFIRMED | `checksum_missing` | 1 |
| NONE-FOUND | `checksum_equal` | 15 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V002-P02/s1`, `V003-P04/s1`, `V004-P03/s1`

Examples (UNVERIFIABLE): `V003-P06/s1`

## D4 — Malformed OTA header

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `not_ota_image_unknown` | 1 |
| CONFIRMED | `total_size_mismatch` | 1 |
| NONE-FOUND | `header_valid` | 16 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V002-P03/s1`, `V003-P05/s1`

Examples (UNVERIFIABLE): `V003-P06/s1`

## D5 — Header identity differs from ledger

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `pid_mismatch` | 1 |
| CONFIRMED | `version_mismatch` | 1 |
| CONFIRMED | `version_string_mismatch` | 1 |
| CONFIRMED | `vid_is_test_vendor` | 1 |
| NONE-FOUND | `identity_equal` | 13 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V001-P02/s1`, `V003-P02/s1`, `V004-P01/s1`, `V004-P02/s1`

Examples (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D6 — Header payload digest differs from payload

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `digest_mismatch` | 1 |
| NONE-FOUND | `digest_equal` | 16 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V002-P04/s1`

Examples (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D7 — Applicable version range differs from ledger

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `min_mismatch` | 1 |
| NONE-FOUND | `header_range_absent` | 1 |
| NONE-FOUND | `range_equal` | 15 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (CONFIRMED): `V002-P05/s1`

Examples (UNVERIFIABLE): `V003-P05/s1`, `V003-P06/s1`

## D8 — Version marked invalid but still served

The finding is NEEDS-REVIEW as a risk: whether a device can receive the image depends on the OTA provider.

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `invalid_served_same_artifact` | 1 |
| NONE-FOUND | `version_valid` | 18 |

Examples (CONFIRMED): `V001-P03/s1`

## D9 — Served version without compliance record, or revoked

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `served_product_not_certified` | 1 |
| NONE-FOUND | `compliance_record_present` | 17 |
| NONE-FOUND | `not_served` | 1 |

Examples (CONFIRMED): `V001-P04/s1`

## D10 — Payload class: plaintext, compressed or encrypted

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `plaintext` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D11 — CSA test certificate or key in plaintext payload

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `no_test_credential` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D12 — Default test passcode and discriminator

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `no_default_passcode` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## D13 — Old Matter SDK / mbedTLS version with known CVEs

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `no_version_string` | 7 |
| UNVERIFIABLE | `compressed_gzip` | 5 |
| UNVERIFIABLE | `encrypted` | 5 |
| UNVERIFIABLE | `no_valid_header` | 1 |
| UNVERIFIABLE | `not_downloaded_http_error` | 1 |

Examples (UNVERIFIABLE): `V001-P03/s1`, `V002-P01/s1`, `V002-P02/s1`, `V002-P04/s1`, `V002-P05/s1`

## Payload classes (D10)

| Class | Entries | Random-block share (min–max) |
|---|---:|---|
| `compressed_gzip` | 5 | 1.00–1.00 |
| `encrypted` | 5 | 1.00–1.00 |
| `plaintext` | 7 | 0.00–0.00 |

Share = fraction of sampled 4 KiB blocks at or above the random entropy threshold; a payload at or above 0.9 with no compression signature is encrypted.

Entries are named by alias only (V<vendor>-P<product>/s<n>: n-th software version of that product in this run's ledger); vendor and product identities are not published.
