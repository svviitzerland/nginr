# Security

Security is one of the three promises of nginr, next to speed and ease. Reports are taken seriously and handled quickly.

## Reporting a vulnerability

Please do not open a public issue.

Report it privately through GitHub instead. Open the **Security** tab of this repository and choose **Report a vulnerability**.

Include what you found, how to reproduce it and the version you tested. You will get an answer within 72 hours.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.2 and later | ✅ |
| 0.1.1 and older | Please upgrade |

## What is in scope

* Anything that gets past `basic_auth`, `allow`, `deny`, `rate_limit` or a matcher by writing a request differently.
* Reading files outside the site root without a symbolic link in it.
* Request smuggling, cache poisoning and crashes or lasting harm caused by a client.
* Anything that lets a request skip `waf` as a whole. A single attack string the rules do not know is a normal issue, please open one in public.

## Verifying a release

Every release binary is built by GitHub Actions from a tagged commit, with a signed build provenance attestation and a SHA-256 checksum. The install script checks the checksum before installing.

To check that a download really came from this repository:

```sh
gh attestation verify nginr-v0.1.2-x86_64-unknown-linux-gnu.tar.gz --repo svviitzerland/nginr
```
