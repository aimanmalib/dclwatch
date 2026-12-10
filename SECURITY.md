# Security policy

## Reporting a vulnerability in DCLWatch

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue for a security problem. We aim to acknowledge a report
within 7 days.

DCLWatch downloads files from hosts it does not control and parses them. The bugs that matter most are those that
let a crafted ledger record or OTA image write outside the cache folder, run code, or exhaust memory or disk. The
fetcher caps sizes and redirects (`data/policy.json`), and image content is only hashed and parsed, never executed.

## Findings about Matter products

DCLWatch reports differences between ledger records and the files they point to. Such findings are about the
vendor's records or images, not about DCLWatch. Report them to the vendor or to the Connectivity Standards Alliance
through their own disclosure processes. This project does not test live devices and publishes vendor findings only
in anonymised form.
