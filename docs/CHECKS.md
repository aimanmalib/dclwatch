# Check rules (D1–D13)

Every OTA entry (a software-version record in the DCL with a non-empty `otaUrl`) gets one label per check. A label
comes with a reason code; `dclwatch report` prints both. The checks read only the cached run: the ledger snapshot, the
fetch record of each URL and the downloaded image. Image bytes are hashed and classified, never executed.

Labels: **CONFIRMED** = the record or the artifact itself shows the problem · **NEEDS-REVIEW** = heuristic, a person
has to confirm · **UNVERIFIABLE** = the evidence could not be obtained · **NONE-FOUND** = checked, nothing found.

Reasons that end in an outcome (`not_downloaded_<outcome>`, `not_fetched_<outcome>`) carry the fetch outcome:
`http_error`, `too_large` (image above the policy size limit), `robots_disallowed`, `robots_unreachable`, `timeout`,
`network`, `tls`.

| Check | Label | Reason | Rule |
|---|---|---|---|
| D1 | CONFIRMED | `plain_http` | `otaUrl` uses the `http:` scheme |
| D1 | CONFIRMED | `redirect_to_http` | an `https:` URL redirects to `http:` |
| D1 | CONFIRMED | `http_gone` | final status is in `checks.gone_statuses` (404, 410) |
| D1 | CONFIRMED | `tls_error` | TLS certificate or handshake failure |
| D1 | CONFIRMED | `unsupported_scheme`, `too_many_redirects` | the URL cannot lead to a file |
| D1 | NEEDS-REVIEW | `http_4xx_refused`, `http_5xx`, `unreachable` | refusal, server error or timeout that may depend on client, region or moment |
| D1 | UNVERIFIABLE | `robots_disallowed`, `robots_unreachable`, `not_fetched` | the host's robots.txt forbids the fetch, or no fetch record |
| D2 | CONFIRMED | `size_missing` | `otaFileSize` empty or 0 |
| D2 | CONFIRMED | `size_field_wrong` | byte count differs from `otaFileSize` but the checksum matches: the ledger field is wrong |
| D2 | CONFIRMED | `size_mismatch` | byte count differs and the file is not the published one |
| D3 | CONFIRMED | `checksum_missing` | `otaChecksum` empty |
| D3 | CONFIRMED | `checksum_type_missing` | `otaChecksum` present, `otaChecksumType` empty or 0 |
| D3 | CONFIRMED | `checksum_hex_not_base64` | the value is the right digest written in hex; the ledger defines base64 |
| D3 | CONFIRMED | `checksum_mismatch` | digest of the served file differs from `otaChecksum` |
| D3 | UNVERIFIABLE | `checksum_type_unknown`, `image_not_kept` | digest type not in the IANA list, or the image was not kept for a non-SHA-256 type |
| D4 | CONFIRMED | `not_ota_image_<kind>` | no `0x1BEEF11E` identifier and the file IS the published one (checksum matches); `<kind>` = zip, gzip, html, unknown, ... |
| D4 | CONFIRMED | `total_size_mismatch`, `payload_size_mismatch` | header sizes disagree with the file |
| D4 | CONFIRMED | `tlv_truncated`, `missing_field`, `tlv_bad_type`, ... | header structure broken (parser reason code) |
| D4 | UNVERIFIABLE | `served_other_content_<kind>` | no identifier and the file is not the published one (e.g. an HTML page) |
| D5 | CONFIRMED | `vid_is_test_vendor` | header vendor ID is a Matter test vendor ID (`checks.test_vendor_ids`, 0xFFF1–0xFFF4) instead of the ledger VID |
| D5 | CONFIRMED | `vid_mismatch`, `pid_mismatch`, `version_mismatch`, `version_string_mismatch` | first header field that differs from the ledger record |
| D6 | CONFIRMED | `digest_mismatch` | the image digest declared in the header differs from the payload |
| D7 | CONFIRMED | `min_mismatch`, `max_mismatch` | header min/max applicable version present and different from the ledger |
| D7 | NONE-FOUND | `header_range_absent` | the header has neither optional field (nothing to compare) |
| D5–D7 | UNVERIFIABLE | `no_valid_header` | the file has no valid Matter OTA header |
| D8 | CONFIRMED (risk NEEDS-REVIEW) | `invalid_served_same_artifact` | `softwareVersionValid` is false and the URL still serves the published file |
| D8 | NEEDS-REVIEW | `invalid_served_other_artifact`, `invalid_served_artifact_not_compared` | invalid version, URL still serves a file that differs or could not be compared |
| D8 | NONE-FOUND | `invalid_not_served`, `version_valid` | |
| D9 | CONFIRMED | `served_version_not_certified` | the URL serves a version with no compliance-info record; the product has records for other versions |
| D9 | CONFIRMED | `served_product_not_certified` | the URL serves a version of a product with no compliance-info record at all |
| D9 | CONFIRMED | `served_revoked` | every compliance record of the version has a status in `checks.compliance_revoked_statuses` (3 = revoked) |
| D9 | UNVERIFIABLE | `compliance_snapshot_incomplete` | the crawl did not finish, so absence cannot be claimed |
| D9 | NONE-FOUND | `compliance_record_present`, `not_served` | |
| D1–D7 | NONE-FOUND | `reachable`, `size_equal`, `checksum_equal`, `header_valid`, `identity_equal`, `digest_equal`, `range_equal` | the value agrees with the ledger or the header |
| D10 | NONE-FOUND | `plaintext` | payload readable by the D11–D13 scans |
| D10 | UNVERIFIABLE | `encrypted`, `compressed_<format>` | D11–D13 cannot see inside |
| D11 | CONFIRMED | `test_private_key`, `test_certificate`, `test_certification_declaration` | a public Matter test credential from `data/test_credentials.json` is in the payload byte for byte (a private key wins when several match) |
| D12 | NEEDS-REVIEW | `passcode_near_discriminator` | the default test setup passcode and the default discriminator (little-endian integers or decimal text) within `payload_scan.max_distance_bytes` of each other |
| D12 | NEEDS-REVIEW | `default_manual_code` | the 11-digit manual pairing code that encodes both defaults |
| D13 | NEEDS-REVIEW | `version_with_cve` | an embedded library version string (`payload_scan.version_rules`) falls in the affected range of a listed CVE |
| D11–D13 | NONE-FOUND | `no_test_credential`, `passcode_only`, `no_default_passcode`, `version_without_listed_cve`, `no_version_string` | `passcode_only` = the passcode constant without the discriminator nearby |
| D11–D13 | UNVERIFIABLE | the D10 reason (`encrypted`, `compressed_<format>`, `no_valid_header`, `not_downloaded_<outcome>`, …) | the payload could not be read as plaintext |

D9 states a ledger fact: no compliance record exists in the DCL for that vendor, product and software version at the
time of the run. It does not claim the product was never tested; certification may be recorded under another product
(for example a family), which is why the two reasons are kept apart.

## D10 thresholds

`data/policy.json` → `payload`: entropy is measured on `block_bytes` (4096) blocks at up to `sample_blocks` (256)
evenly spaced offsets of the payload. A block at or above `block_entropy_random_min` (7.9 bits per byte) counts as
random; a payload whose share of random blocks reaches `encrypted_random_share_min` (0.9) and starts with no known
compression signature (`compressed_magics`) is `encrypted`. The measured range per class is written to the findings
file (`payload_share_range`, with each class's margin to the threshold). On run 1 the share was bimodal, but the gap is
small: plaintext images between 0 and 0.83 (margin 0.07 below the threshold), encrypted ones between 0.93 and 1.0
(margin 0.03 above it), so a different block size or threshold could move a few images across the line.

## D11–D13 sources

- **D11.** `data/test_credentials.json` is generated by `python -m dclwatch.testcreds <checkout> --commit <sha>` from the
  `credentials/test/attestation`, `credentials/development/attestation` and `credentials/test/certification-declaration`
  folders of `project-chip/connectedhomeip` at the commit in `payload_scan.credentials_source` (Apache-2.0). Each file
  keeps its SHA-256 fingerprint; the searched needle is the whole DER for certificates and declarations and the 32-byte
  private scalar for SEC1 P-256 keys. Only an 8-byte prefix and the SHA-256 of each needle are stored: a prefix hit is
  confirmed by hashing the full window.
- **D12.** `payload_scan.default_passcode` (20202021) and `default_discriminator` (3840) are the SDK's test setup values.
  A compiled-in constant is not proof that a device uses it, hence NEEDS-REVIEW.
- **D13.** `payload_scan.version_rules`: a regular expression per library and the CVEs with affected ranges taken from
  the NVD CPE configuration of each CVE (mbedTLS), or from the CVE description where NVD lists no configuration (Matter
  SDK, "through 1.4.0.0"). A backported fix keeps the old version string, hence NEEDS-REVIEW.
