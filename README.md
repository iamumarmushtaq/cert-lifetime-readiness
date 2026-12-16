# cert-lifetime-readiness

[![CI](https://github.com/iamumarmushtaq/cert-lifetime-readiness/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/cert-lifetime-readiness/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/cert-lifetime-readiness/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/cert-lifetime-readiness) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find out which of your HTTPS certificates will break under the new short lifetimes, and fix them before they do.**

Browsers and certificate authorities agreed to shorten how long a public TLS certificate may last:

| Issued from | Longest allowed |
|---|---|
| before 15 Mar 2026 | 398 days |
| 15 Mar 2026 | 200 days |
| **15 Mar 2027** | **100 days** |
| 15 Mar 2029 | 47 days |

A certificate someone renews by hand once a year will soon need renewing about 8 times a year. Most free checkers only tell you the expiry date. This one tells you when each certificate will next be renewed, how short the new one will have to be, whether renewal looks automatic, and which ones to automate first.

## Run

No install, no third-party packages. Python 3.10 or newer:

```bash
python3 cert_lifetime_readiness.py examples/certs --now 2026-12-16
```

More ways to use it:

```bash
python3 cert_lifetime_readiness.py /etc/ssl/mysite/              # every .pem/.crt/.cer/.der in a folder
python3 cert_lifetime_readiness.py --remote mysite.example        # one handshake to your own server
python3 cert_lifetime_readiness.py --hosts-file my-domains.txt    # one host per line
python3 cert_lifetime_readiness.py certs/ --renew-before 14       # you renew 14 days before expiry
python3 cert_lifetime_readiness.py certs/ --json
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/cert-lifetime-readiness` and run `cert-lifetime-readiness`.

## Sample output

```console
$ python3 cert_lifetime_readiness.py examples/certs --now 2026-12-16
4 certificate(s) checked on 2026-12-16: 2 act now, 1 at risk, 1 ready, 0 expired

[ACT NOW] legacy.example.org
  issuer        Example Trust TLS RSA CA (demo) (Example Trust Inc)
  lasts         396 days, 30 left (until 2027-01-15)
  next renewal  around 2026-12-16, new limit then: 200 days
  - looks renewed by hand; your next certificate can last only 200 days, not 396
  - the limit drops to 100 days on 15 Mar 2027
  - renewals a year: at least 1 now, 2 after your next renewal, 8 from 2029
  - switch to ACME (certbot, acme.sh, Caddy, or your host's auto-renew) before 16 Dec 2026

[ACT NOW] shop.example.com
  issuer        Example Trust TLS RSA CA (demo) (Example Trust Inc)
  lasts         397 days, 107 left (until 2027-04-02)
  next renewal  around 2027-03-03, new limit then: 200 days
  - looks renewed by hand; your next certificate can last only 200 days, not 397
  - the limit drops to 100 days on 15 Mar 2027
  - renewals a year: at least 1 now, 2 after your next renewal, 8 from 2029
  - switch to ACME (certbot, acme.sh, Caddy, or your host's auto-renew) before 03 Mar 2027

[AT RISK] billing.example.com
  issuer        Example Trust TLS RSA CA (demo) (Example Trust Inc)
  lasts         199 days, 93 left (until 2027-03-19)
  next renewal  around 2027-02-17, new limit then: 200 days
  - looks renewed by hand
  - the limit drops to 100 days on 15 Mar 2027
  - renewals a year: at least 2 now, 2 after your next renewal, 8 from 2029
  - switch to ACME (certbot, acme.sh, Caddy, or your host's auto-renew) before 17 Feb 2027

[READY] blog.example.com
  issuer        E7 (demo, not real) (Let's Encrypt)
  lasts         90 days, 64 left (until 2027-02-18)
  next renewal  around 2027-01-19, new limit then: 200 days
  - issued by an ACME certificate authority, so renewal is most likely automatic
  - make sure your ACME client renews by itself: from 15 Mar 2029 certificates last 47 days

Limits: 200 days from 15 Mar 2026, 100 days from 15 Mar 2027, 47 days from 15 Mar 2029.
```

The demo certificates are made up for this repo.

## What the labels mean

- **READY:** issued by an ACME certificate authority (Let's Encrypt, ZeroSSL, Google Trust Services and others) or already short-lived, so renewal is most likely automatic.
- **AT RISK:** looks renewed by hand. It will need renewing more and more often.
- **ACT NOW:** looks renewed by hand, and the next renewal is within 120 days or the next certificate has to be shorter than this one.
- **EXPIRED:** already expired.

"Renewed by hand" is a guess from the issuer and the certificate's length. If you already renew automatically through your host, you're fine.

## Exit codes

- `0`: nothing marked ACT NOW or EXPIRED, and every file and host loaded
- `1`: something needs action, or a file or host couldn't be read
- `2`: bad arguments

## Scope

It reads certificate files on disk, or makes one TLS handshake to a server you name and reads the certificate. It sends nothing else. Only check servers you own or run.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
