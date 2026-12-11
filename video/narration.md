# DCLWatch pitch video: narration script

Built by `slides/build_slides.py` from `slides/content.json`; numbers come from `results/`.
Estimated length at 150 words per minute: **4:04** (limit 4:30).

## 0:00 Slide 1: title (~11 s)

*Visual: slide: SAFE-IoT — Cover*

Matter devices can be updated from a public ledger. DCLWatch, our Track 1 entry, checks whether what that ledger says matches what is actually served.

## 0:11 Slide 2: problem (~27 s)

*Visual: slide: SAFE-IoT — Dark Content*

In Matter, an OTA provider, usually the home controller, looks up a software version in the Distributed Compliance Ledger run by the Connectivity Standards Alliance. It downloads the image from the URL recorded there and trusts the size, checksum, valid flag and version range in the same record. Existing tools parse the image or browse the ledger. None that we found checks one against the other.

## 0:38 Slide 3: flow (~18 s)

*Visual: slide: SAFE-IoT — Two Column*

DCLWatch reads every model and version from the ledger's public interface, downloads each listed image politely, and parses its OTA header. Then it compares the two sides field by field: identifiers, version, size, checksum, applicable range, the valid flag and the compliance record.

## 0:57 Slide 4: checks (~21 s)

*Visual: slide: SAFE-IoT — Light Content*

Each check maps to a class in the Track 1 taxonomy: insecure update mechanisms, or inconsistencies between the specification and what vendors deploy. Check D10 classifies the payload, and encrypted payloads are never guessed at. Every verdict is confirmed, needs review, unverifiable, or none found, and carries a reason code.

## 1:18 Screen recording: harness (~26 s)

*Visual: screen: terminal recording of safeiot/pipeline_harness/dclwatch/run.sh quick on the committed synthetic sample (19 cases), then the Markdown report written by that run*

Here is the SafeIoT pipeline harness on its committed sample. It checks 19 synthetic cases, one for each kind of defect plus clean controls, and flags 19 of 19 as expected, with no network. Its report gives every check a label, a reason code and anonymised examples, in English and Malay. The same command with a live option reads the real ledger.

## 1:43 Slide 5: run-divider (~15 s)

*Visual: slide: SAFE-IoT — Section Divider*

Then we ran it on the whole production ledger: 5,687 of 5,687 models, 6,307 software versions, and 399 images downloaded from 71 vendor hosts, at no more than one request per second per host.

## 1:58 Slide 6: findings (~12 s)

*Visual: slide: SAFE-IoT — Light Content*

224 of 449 OTA entries, 50 percent, from 36 of 56 vendors, carry at least one confirmed defect. Vendors are anonymised; the mapping never leaves the measuring machine.

## 2:10 Slide 7: examples (~31 s)

*Visual: slide: SAFE-IoT — Two Column*

The largest group: 132 entries serve a version or product with no compliance record. 45 are marked invalid while the same file is still served. 15 plaintext images ship the private key of the SDK's public development attestation credentials, so a device using it cannot prove it is genuine. And some records cannot be checked at all: 13 checksums are written in hex instead of base64, so a careful provider must refuse a legitimate update.

## 2:41 Slide 8: baseline (~23 s)

*Visual: slide: SAFE-IoT — Dark Content*

To test the wiring we built 190 synthetic images with the Matter SDK's own tool and planted 16 kinds of defect. DCLWatch finds all of them with no false positives on clean controls. The SDK tool alone sees 3 kinds; the other 13 only show up when the image is compared with the ledger.

## 3:04 Slide 9: continuous (~23 s)

*Visual: slide: SAFE-IoT — Light Content*

One run is a snapshot, so we ran it again 24 hours later and compared record by record. The ledger gained 19 versions and lost 0; 0 were newly marked invalid. 0 links stopped serving their file and 2 now serve a different one. Findings appeared on 0 version and check pairs and disappeared on 0.

## 3:27 Slide 10: limits (~25 s)

*Visual: slide: SAFE-IoT — Dark Content*

The limits are stated plainly. 302 of 393 payloads are encrypted, so content checks say unverifiable. We do not verify vendor signatures, and we measure from one vantage point. DCLWatch reads only public data, sends only GET requests, touches no device and never runs image content. Per-vendor results will go to the vendors and the Alliance after the event.

## 3:52 Slide 11: close (~12 s)

*Visual: slide: SAFE-IoT — Section Divider*

DCLWatch is open source under the MIT licence and ships as a SafeIoT pipeline stage. Clone the repository and run the quick harness to see every check fire.
