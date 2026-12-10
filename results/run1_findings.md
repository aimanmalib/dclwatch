# DCLWatch findings — run 1

449 OTA entries (software-version records with an otaUrl); 406 of them were downloaded and inspected. Counts are entries per label.

| Check | Class | CONFIRMED | NEEDS-REVIEW | UNVERIFIABLE | NONE-FOUND |
|---|---|---:|---:|---:|---:|
| D1 OTA URL reachability and transport | insecure firmware update mechanisms | 4 | 12 | 13 | 420 |
| D2 Image size differs from ledger otaFileSize | insecure firmware update mechanisms | 26 | 0 | 43 | 380 |
| D3 Image digest differs from ledger otaChecksum, or checksum missing | insecure firmware update mechanisms | 28 | 0 | 43 | 378 |
| D4 Malformed OTA header | specification–implementation inconsistencies | 9 | 0 | 48 | 392 |
| D5 Header identity differs from ledger | specification–implementation inconsistencies | 47 | 0 | 56 | 346 |
| D6 Header payload digest differs from payload | insecure firmware update mechanisms | 3 | 0 | 56 | 390 |
| D7 Applicable version range differs from ledger | specification–implementation inconsistencies | 0 | 0 | 56 | 393 |
| D8 Version marked invalid but still served | insecure firmware update mechanisms | 45 | 2 | 0 | 402 |
| D9 Served version without compliance record, or revoked | specification–implementation inconsistencies | 132 | 0 | 13 | 304 |
| D10 Payload class: plaintext, compressed or encrypted | — | 0 | 0 | 362 | 87 |
| D11 CSA test certificate or key in plaintext payload | hard-coded or default credentials | 16 | 0 | 362 | 71 |
| D12 Default test passcode and discriminator | hard-coded or default credentials | 0 | 8 | 362 | 79 |
| D13 Old Matter SDK / mbedTLS version with known CVEs | known vulnerable software dependencies | 0 | 0 | 362 | 87 |

Labels:

- **CONFIRMED**: Direct, deterministic evidence: the artifact or ledger record itself shows the problem.
- **NEEDS-REVIEW**: Heuristic evidence: a person has to confirm whether it is a real problem.
- **UNVERIFIABLE**: The evidence cannot be obtained (download failed, unknown format, encrypted payload).
- **NONE-FOUND**: The check ran and found no evidence of the problem.

## D1 — OTA URL reachability and transport

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `http_gone` | 4 |
| NEEDS-REVIEW | `http_4xx_refused` | 7 |
| NEEDS-REVIEW | `http_5xx` | 5 |
| NONE-FOUND | `reachable` | 420 |
| UNVERIFIABLE | `robots_disallowed` | 13 |

Examples (CONFIRMED): `V009-P13/s1`, `V009-P13/s2`, `V075-P01/s1`, `V078-P02/s4`

Examples (NEEDS-REVIEW): `V009-P01/s1`, `V009-P01/s2`, `V009-P01/s3`, `V009-P15/s1`, `V009-P15/s2`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V073-P01/s2`, `V073-P02/s2`

## D2 — Image size differs from ledger otaFileSize

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `size_field_wrong` | 16 |
| CONFIRMED | `size_mismatch` | 4 |
| CONFIRMED | `size_missing` | 6 |
| NONE-FOUND | `size_equal` | 380 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (CONFIRMED): `V019-P03/s4`, `V019-P03/s5`, `V019-P04/s4`, `V019-P04/s5`, `V019-P05/s4`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D3 — Image digest differs from ledger otaChecksum, or checksum missing

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `checksum_hex_not_base64` | 13 |
| CONFIRMED | `checksum_mismatch` | 7 |
| CONFIRMED | `checksum_missing` | 6 |
| CONFIRMED | `checksum_type_missing` | 2 |
| NONE-FOUND | `checksum_equal` | 378 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (CONFIRMED): `V020-P10/s1`, `V020-P11/s1`, `V040-P02/s2`, `V043-P16/s1`, `V043-P31/s1`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D4 — Malformed OTA header

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `not_ota_image_zip` | 8 |
| CONFIRMED | `total_size_mismatch` | 1 |
| NONE-FOUND | `header_valid` | 392 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |
| UNVERIFIABLE | `served_other_content_html` | 3 |
| UNVERIFIABLE | `served_other_content_unknown` | 2 |

Examples (CONFIRMED): `V020-P01/s1`, `V020-P01/s2`, `V020-P01/s7`, `V020-P01/s8`, `V020-P01/s9`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D5 — Header identity differs from ledger

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `pid_mismatch` | 10 |
| CONFIRMED | `version_mismatch` | 3 |
| CONFIRMED | `version_string_mismatch` | 15 |
| CONFIRMED | `vid_is_test_vendor` | 13 |
| CONFIRMED | `vid_mismatch` | 6 |
| NONE-FOUND | `identity_equal` | 346 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (CONFIRMED): `V004-P03/s2`, `V004-P03/s3`, `V020-P04/s2`, `V020-P05/s2`, `V020-P05/s3`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D6 — Header payload digest differs from payload

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `digest_mismatch` | 3 |
| NONE-FOUND | `digest_equal` | 390 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (CONFIRMED): `V043-P17/s1`, `V043-P17/s2`, `V051-P09/s1`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D7 — Applicable version range differs from ledger

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `header_range_absent` | 382 |
| NONE-FOUND | `range_equal` | 11 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V009-P01/s1`, `V009-P01/s2`

## D8 — Version marked invalid but still served

The finding is NEEDS-REVIEW as a risk: whether a device can receive the image depends on the OTA provider.

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `invalid_served_same_artifact` | 45 |
| NEEDS-REVIEW | `invalid_served_artifact_not_compared` | 2 |
| NONE-FOUND | `invalid_not_served` | 1 |
| NONE-FOUND | `version_valid` | 401 |

Examples (CONFIRMED): `V006-P01/s1`, `V006-P04/s1`, `V006-P06/s1`, `V006-P06/s2`, `V006-P07/s1`

Examples (NEEDS-REVIEW): `V020-P01/s6`, `V020-P02/s4`

## D9 — Served version without compliance record, or revoked

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `served_product_not_certified` | 48 |
| CONFIRMED | `served_version_not_certified` | 84 |
| NONE-FOUND | `compliance_record_present` | 288 |
| NONE-FOUND | `not_served` | 16 |
| UNVERIFIABLE | `not_fetched_robots_disallowed` | 13 |

Examples (CONFIRMED): `V004-P02/s1`, `V004-P03/s2`, `V004-P03/s3`, `V005-P01/s2`, `V006-P02/s1`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V007-P01/s1`, `V073-P01/s2`, `V073-P02/s2`

## D10 — Payload class: plaintext, compressed or encrypted

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `plaintext` | 87 |
| UNVERIFIABLE | `compressed_xz` | 4 |
| UNVERIFIABLE | `encrypted` | 302 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V005-P01/s2`, `V005-P01/s3`, `V005-P01/s4`

## D11 — CSA test certificate or key in plaintext payload

| Label | Reason | Entries |
|---|---|---:|
| CONFIRMED | `test_private_key` | 16 |
| NONE-FOUND | `no_test_credential` | 71 |
| UNVERIFIABLE | `compressed_xz` | 4 |
| UNVERIFIABLE | `encrypted` | 302 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (CONFIRMED): `V006-P12/s1`, `V006-P12/s2`, `V020-P03/s2`, `V020-P03/s3`, `V020-P04/s1`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V005-P01/s2`, `V005-P01/s3`, `V005-P01/s4`

## D12 — Default test passcode and discriminator

| Label | Reason | Entries |
|---|---|---:|
| NEEDS-REVIEW | `passcode_near_discriminator` | 8 |
| NONE-FOUND | `no_default_passcode` | 57 |
| NONE-FOUND | `passcode_only` | 22 |
| UNVERIFIABLE | `compressed_xz` | 4 |
| UNVERIFIABLE | `encrypted` | 302 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (NEEDS-REVIEW): `V020-P05/s4`, `V101-P01/s1`, `V101-P01/s2`, `V101-P02/s1`, `V101-P02/s2`

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V005-P01/s2`, `V005-P01/s3`, `V005-P01/s4`

## D13 — Old Matter SDK / mbedTLS version with known CVEs

| Label | Reason | Entries |
|---|---|---:|
| NONE-FOUND | `no_version_string` | 87 |
| UNVERIFIABLE | `compressed_xz` | 4 |
| UNVERIFIABLE | `encrypted` | 302 |
| UNVERIFIABLE | `no_valid_header` | 13 |
| UNVERIFIABLE | `not_downloaded_http_error` | 16 |
| UNVERIFIABLE | `not_downloaded_robots_disallowed` | 13 |
| UNVERIFIABLE | `not_downloaded_too_large` | 14 |

Examples (UNVERIFIABLE): `V004-P01/s2`, `V004-P03/s1`, `V005-P01/s2`, `V005-P01/s3`, `V005-P01/s4`

## Payload classes (D10)

| Class | Entries | Random-block share (min–max) |
|---|---:|---|
| `compressed_xz` | 4 | 1.00–1.00 |
| `encrypted` | 302 | 0.93–1.00 |
| `plaintext` | 87 | 0.00–0.83 |

Share = fraction of sampled 4 KiB blocks at or above the random entropy threshold; a payload at or above 0.9 with no compression signature is encrypted.

Entries are named by alias only (V<vendor>-P<product>/s<n>: n-th software version of that product in this run's ledger); vendor and product identities are not published.
