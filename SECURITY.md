# Security

Security is one of the three promises of nginr, next to speed and ease. Reports are taken seriously and handled quickly.

## Reporting a vulnerability

Please do not open a public issue.

Report it privately through GitHub instead. Open the **Security** tab of this repository and choose **Report a vulnerability**.

Include what you found, how to reproduce it and the version you tested. You will get an answer within 72 hours.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Verifying a release

Every release binary is built by GitHub Actions from a tagged commit, with a signed build provenance attestation and a SHA-256 checksum. The install script checks the checksum before installing.

To check that a download really came from this repository:

```sh
gh attestation verify nginr-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo svviitzerland/nginr
```
