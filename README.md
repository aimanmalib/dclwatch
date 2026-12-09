# DCLWatch

Continuous verification of Matter OTA software images against the Distributed Compliance Ledger (DCL).

DCLWatch is being built as a Track 1 (IoT Vulnerability Detection) submission to the **SafeIoT Hackathon 2026**.
It reads the public DCL, downloads the OTA images that vendors publish there, and checks each image's header,
checksum, size, applicable version range and validity status against the ledger record.

Status: under active development. Setup, usage and reproducibility instructions will follow in this file.

License: MIT.
