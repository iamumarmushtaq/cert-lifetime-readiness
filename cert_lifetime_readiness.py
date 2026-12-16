#!/usr/bin/env python3
"""cert-lifetime-readiness: will your TLS certificates survive the new short lifetimes?

Browsers and certificate authorities agreed (CA/Browser Forum ballot SC-081)
to cut the maximum life of public TLS certificates in steps:

    issued before 2026-03-15   398 days
    from 2026-03-15            200 days
    from 2027-03-15            100 days
    from 2029-03-15             47 days

A certificate renewed by hand once a year will soon need renewing 8 times a
year. This tool reads your certificates (files, or one handshake to your own
server), works out when each one will next be renewed, what the limit will
be then, and whether it looks automated. It tells you which ones to automate
first and by when.

Standard library only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import ssl
import sys
import tempfile
from datetime import datetime, timedelta, timezone

__version__ = "0.1.0"

UTC = timezone.utc
SCHEDULE = [  # (rule starts, max days for certificates issued from that day)
    (datetime(2029, 3, 15, tzinfo=UTC), 47),
    (datetime(2027, 3, 15, tzinfo=UTC), 100),
    (datetime(2026, 3, 15, tzinfo=UTC), 200),
]
OLD_MAX = 398

# Organisation names of CAs that issue through ACME (automatic renewal).
ACME_ISSUERS = [
    "let's encrypt", "zerossl", "google trust services", "buypass", "ssl.com", "actalis",
    "sectigo limited (acme)", "e-tugra", "harica",
]
PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)
CERT_EXT = (".pem", ".crt", ".cer", ".der")

READY, AT_RISK, ACT_NOW, EXPIRED = "READY", "AT RISK", "ACT NOW", "EXPIRED"
RANK = {EXPIRED: 0, ACT_NOW: 1, AT_RISK: 2, READY: 3}


class CertError(Exception):
    pass


def max_days_for(issue: datetime) -> int:
    """Longest validity a public certificate issued on this date may have."""
    for start, days in SCHEDULE:
        if issue >= start:
            return days
    return OLD_MAX


def next_rule_change(after: datetime) -> tuple[datetime, int] | None:
    for start, days in reversed(SCHEDULE):
        if start > after:
            return start, days
    return None


# ---------------------------------------------------------------- decoding
def decode_pem(pem: str) -> dict:
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        raise CertError("this Python build cannot decode certificates without extra packages")
    fd, name = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(pem)
        return decoder(name)
    except (ssl.SSLError, ValueError) as exc:
        raise CertError(f"not a valid certificate ({exc})") from None
    finally:
        os.unlink(name)


def load_file(path: str) -> list[dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    text = data.decode("ascii", errors="replace")
    blocks = PEM_BLOCK.findall(text)
    if blocks:
        # The first certificate in a chain file is the server's own.
        return [decode_pem(blocks[0] + "\n")]
    if data[:1] != b"\x30":
        raise CertError("neither PEM nor DER")
    return [decode_pem(ssl.DER_cert_to_PEM_cert(data))]


def fetch_remote(target: str, timeout: float = 10.0) -> dict:
    """One TLS handshake to a server you own. Sends no application data."""
    host, _, port_s = target.partition(":")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only read dates; expired certs must still load
    with socket.create_connection((host, int(port_s or 443)), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise CertError(f"{target}: server sent no certificate")
    return decode_pem(ssl.DER_cert_to_PEM_cert(der))


def _names(rdns) -> dict:
    out: dict = {}
    for rdn in rdns or ():
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def _time(text: str) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), UTC)


# ---------------------------------------------------------------- analysis
def looks_automated(issuer_org: str, lifetime_days: float) -> bool:
    org = issuer_org.lower()
    return any(name in org for name in ACME_ISSUERS) or lifetime_days <= 90


def assess(raw: dict, now: datetime, source: str, renew_before: int = 30) -> dict:
    subj = _names(raw.get("subject"))
    issuer = _names(raw.get("issuer"))
    start, end = _time(raw["notBefore"]), _time(raw["notAfter"])
    lifetime = (end - start).total_seconds() / 86400
    sans = [v for k, v in raw.get("subjectAltName", ()) if k == "DNS"]
    name = subj.get("commonName") or (sans[0] if sans else source)
    issuer_org = issuer.get("organizationName", "")
    issuer_label = issuer.get("commonName", "?") + (f" ({issuer_org})" if issuer_org else "")
    auto = looks_automated(issuer_org, lifetime)
    self_signed = raw.get("subject") == raw.get("issuer")

    days_left = (end - now).total_seconds() / 86400
    renew_on = max(end - timedelta(days=renew_before), now)
    next_max = max_days_for(renew_on)
    renewals_now = math.ceil(365 / lifetime)
    renewals_next = math.ceil(365 / min(next_max, lifetime))
    change = next_rule_change(renew_on)
    final_max = SCHEDULE[0][1]
    renewals_2029 = math.ceil(365 / final_max)

    reasons = []
    if days_left <= 0:
        status = EXPIRED
        reasons.append(f"expired {math.ceil(-days_left)} days ago")
    elif auto:
        status = READY
        reasons.append("issued by an ACME certificate authority, so renewal is most likely automatic")
        if lifetime > final_max:
            reasons.append(f"make sure your ACME client renews by itself: from 15 Mar 2029 certificates last {final_max} days")
    else:
        if next_max < lifetime - 1:
            status = ACT_NOW if (renew_on - now).days <= 120 else AT_RISK
            reasons.append(f"looks renewed by hand; your next certificate can last only {next_max} days, not {round(lifetime)}")
        else:
            status = AT_RISK
            reasons.append("looks renewed by hand")
        if change:
            reasons.append(f"the limit drops to {change[1]} days on {change[0].strftime('%d %b %Y')}")
        reasons.append(f"renewals a year: at least {renewals_now} now, {renewals_next} after your next renewal, "
                       f"{renewals_2029} from 2029")
        reasons.append("switch to ACME (certbot, acme.sh, Caddy, or your host's auto-renew) before "
                       + renew_on.strftime("%d %b %Y"))
    if self_signed:
        reasons.append("self-signed: the public limits only bind public CAs, but short lives are still good practice")
    over = lifetime > max_days_for(start) + 1
    if over and not self_signed:
        reasons.append(f"lasts {round(lifetime)} days, longer than the {max_days_for(start)} days public CAs may issue "
                       "on that date, so it's likely from a private CA")
    return {
        "name": name, "source": source, "issuer": issuer_label, "sans": sans,
        "not_before": start.isoformat(), "not_after": end.isoformat(),
        "lifetime_days": round(lifetime, 1), "days_left": math.floor(days_left),
        "automated_guess": auto, "next_renewal": renew_on.date().isoformat(),
        "max_days_at_next_renewal": next_max,
        "next_rule_change": ({"date": change[0].date().isoformat(), "max_days": change[1]} if change else None),
        "status": status, "reasons": reasons,
    }


def collect(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for dirpath, _, files in os.walk(p):
                out += [os.path.join(dirpath, f) for f in sorted(files) if f.lower().endswith(CERT_EXT)]
        else:
            out.append(p)
    return sorted(out)


def run(paths: list[str], remotes: list[str], now: datetime, renew_before: int = 30) -> dict:
    results, errors = [], []
    for path in collect(paths):
        try:
            for raw in load_file(path):
                results.append(assess(raw, now, path, renew_before))
        except (OSError, CertError) as exc:
            errors.append({"source": path, "error": str(exc)})
    for target in remotes:
        try:
            results.append(assess(fetch_remote(target), now, target, renew_before))
        except (OSError, CertError) as exc:
            errors.append({"source": target, "error": str(exc)})
    results.sort(key=lambda r: (RANK[r["status"]], r["next_renewal"]))
    counts = {s: sum(1 for r in results if r["status"] == s) for s in RANK}
    return {"version": __version__, "checked_at": now.isoformat(), "certificates": results,
            "errors": errors, "counts": counts}


# ---------------------------------------------------------------- output
def render(rep: dict) -> str:
    c = rep["counts"]
    certs = rep["certificates"]
    lines = [f"{len(certs)} certificate(s) checked on {rep['checked_at'][:10]}: "
             f"{c[ACT_NOW]} act now, {c[AT_RISK]} at risk, {c[READY]} ready, {c[EXPIRED]} expired", ""]
    for r in certs:
        lines.append(f"[{r['status']}] {r['name']}")
        lines.append(f"  issuer        {r['issuer']}")
        lines.append(f"  lasts         {round(r['lifetime_days'])} days, {r['days_left']} left (until {r['not_after'][:10]})")
        lines.append(f"  next renewal  around {r['next_renewal']}, new limit then: {r['max_days_at_next_renewal']} days")
        for reason in r["reasons"]:
            lines.append(f"  - {reason}")
        lines.append("")
    for e in rep["errors"]:
        lines.append(f"[ERROR] {e['source']}: {e['error']}")
    lines.append("Limits: 200 days from 15 Mar 2026, 100 days from 15 Mar 2027, 47 days from 15 Mar 2029.")
    return "\n".join(lines).rstrip()


def parse_now(text: str | None) -> datetime:
    if not text:
        return datetime.now(UTC)
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="cert-lifetime-readiness",
        description="Check whether your TLS certificates are ready for the 200, 100 and 47-day lifetime limits.")
    p.add_argument("paths", nargs="*", help="certificate files or folders (.pem .crt .cer .der)")
    p.add_argument("--remote", action="append", default=[], metavar="HOST[:PORT]",
                   help="read the certificate from your own server with one handshake (repeatable)")
    p.add_argument("--hosts-file", help="file with one HOST[:PORT] per line, for --remote")
    p.add_argument("--renew-before", type=int, default=30, metavar="DAYS",
                   help="how many days before expiry you renew (default: 30)")
    p.add_argument("--now", help="pretend today is this date (YYYY-MM-DD), for testing")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = p.parse_args(argv)
    remotes = list(a.remote)
    if a.hosts_file:
        with open(a.hosts_file, encoding="utf-8") as fh:
            remotes += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not a.paths and not remotes:
        p.error("give certificate files or folders, or --remote HOST")
    for path in a.paths:
        if not os.path.exists(path):
            print(f"error: {path} does not exist", file=sys.stderr)
            return 2
    try:
        now = parse_now(a.now)
    except ValueError:
        print("error: --now must look like 2027-01-31", file=sys.stderr)
        return 2
    rep = run(a.paths, remotes, now, a.renew_before)
    print(json.dumps(rep, indent=2) if a.json else render(rep))
    bad = rep["counts"][ACT_NOW] + rep["counts"][EXPIRED] + len(rep["errors"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
