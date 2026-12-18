"""metoc: ocsp report.

Reads a PEM bundle and reports, per certificate, whether it names an OCSP
responder (the Authority Information Access extension).
``pass``: OCSP URL present. ``note``: no OCSP URL, or the block cannot be
decoded. ``repair``: PEM label other than CERTIFICATE (for example
X509 CERTIFICATE) or CRLF line endings; --write re-emits clean PEM.

>>> NO_OCSP = ROOT_DER.replace(OCSP_OID, OCSP_OID[:-1] + b"\\x02")
>>> info = parse_cert(NO_OCSP)
>>> info["cn"], info["ocsp"]
('Metoc Test CA', None)
>>> info = parse_cert(ROOT_DER)
>>> info["cn"], info["ocsp"]
('Metoc Test CA', 'http://ocsp.metoc.test')
>>> import tempfile, os
>>> p = os.path.join(tempfile.mkdtemp(), "b.pem")
>>> _ = open(p, "w").write(ROOT_PEM.replace("CERTIFICATE", "X509 CERTIFICATE") + clean_pem(NO_OCSP) + "-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n")
>>> run([p])
metoc [repair] certificate #1: Metoc Test CA (ocsp http://ocsp.metoc.test)
metoc [note] certificate #2: Metoc Test CA (no ocsp)
metoc [note] certificate #3: undecodable certificate
1
>>> run(["--limit", "1", p])
metoc [repair] certificate #1: Metoc Test CA (ocsp http://ocsp.metoc.test)
1
>>> run(["--write", "--silent", p])
1
>>> open(p + ".fixed").read().count("BEGIN CERTIFICATE")
3
>>> run([])
2
"""
import base64
import binascii
import re
import sys

VERSION = "0.3.6"
USAGE = "usage: metoc [--silent] [--write] [--limit N] FILE|-"
OCSP_OID = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01"
CN_OID = b"\x06\x03\x55\x04\x03"
PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)


def _tlv(b, i):
    """Return (tag, value_start, value_end) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i : i + k], "big")
        i += k
    return tag, i, i + n


def parse_cert(der):
    """Return {"cn": subject common name or None, "ocsp": responder URL or None}."""
    _, s, _ = _tlv(der, 0)  # Certificate
    _, p, end = _tlv(der, s)  # TBSCertificate
    kids = []
    while p < end:
        tag, vs, ve = _tlv(der, p)
        kids.append((tag, p, vs, ve))
        p = ve
    subject = kids[5 if kids[0][0] == 0xA0 else 4]
    cn = None
    at = der.find(CN_OID, subject[2], subject[3])
    if at >= 0:
        _, vs, ve = _tlv(der, at + len(CN_OID))
        cn = der[vs:ve].decode("utf-8", "replace")
    ocsp = None
    at = der.find(OCSP_OID)
    if at >= 0 and der[at + len(OCSP_OID)] == 0x86:
        _, vs, ve = _tlv(der, at + len(OCSP_OID))
        ocsp = der[vs:ve].decode("ascii", "replace")
    return {"cn": cn, "ocsp": ocsp}


def clean_pem(der):
    """PEM text with the standard label and 64-column lines."""
    b64 = base64.b64encode(der).decode()
    body = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % body


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    silent = write = use_stdin = False
    limit = None
    paths = []
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--silent":
            silent = True
        elif a == "--write":
            write = True
        elif a == "-":
            use_stdin = True
        elif a == "--limit":
            try:
                limit = int(args.pop(0))
                assert limit > 0
            except (IndexError, ValueError, AssertionError):
                print("metoc: --limit needs a positive integer", file=sys.stderr)
                return 2
        elif a.startswith("--"):
            print("metoc: unknown flag " + a, file=sys.stderr)
            return 2
        else:
            paths.append(a)
    if not use_stdin and len(paths) != 1:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        text = sys.stdin.read() if use_stdin else open(paths[0], encoding="utf-8", newline="").read()
    except (OSError, UnicodeDecodeError) as exc:
        print("metoc: cannot read input: %s" % exc, file=sys.stderr)
        return 2
    findings, out = 0, []
    for n, m in enumerate(PEM.finditer(text), 1):
        if limit and n > limit:
            break
        try:
            der = base64.b64decode("".join(m.group(2).split()), validate=True)
            info = parse_cert(der)
        except (binascii.Error, IndexError, ValueError):
            status, label, der = "note", "undecodable certificate", None
        else:
            odd = m.group(1) != "CERTIFICATE" or "\r" in m.group(0)
            status = "note" if not info["ocsp"] else ("repair" if odd else "pass")
            label = "%s (%s)" % (info["cn"], "ocsp " + info["ocsp"] if info["ocsp"] else "no ocsp")
        out.append(clean_pem(der) if der else m.group(0) + "\n")
        findings += status != "pass"
        if not silent:
            print("metoc [%s] certificate #%d: %s" % (status, n, label[:70]))
    if write and not use_stdin:
        with open(paths[0] + ".fixed", "w", encoding="utf-8") as fh:
            fh.write("".join(out))
    return 1 if findings else 0

ROOT_PEM = """-----BEGIN CERTIFICATE-----
MIIBcDCCARagAwIBAgIJAJBsXqsTqPJwMAoGCCqGSM49BAMCMBgxFjAUBgNVBAMM
DU1ldG9jIFRlc3QgQ0EwIBcNMjYxMjE4MDg0MTE2WhgPMjEyNjExMjQwODQxMTZa
MBgxFjAUBgNVBAMMDU1ldG9jIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAAQ1jA8oBLcBYbrTZVbjaiqMU4nTX2d+j2wo786cuVzhU+aA4CtsdCGXPVRT
06tqFt78NaXQ0p3zWC0kJjQ4CXZIo0cwRTAPBgNVHRMBAf8EBTADAQH/MDIGCCsG
AQUFBwEBBCYwJDAiBggrBgEFBQcwAYYWaHR0cDovL29jc3AubWV0b2MudGVzdDAK
BggqhkjOPQQDAgNIADBFAiB8l4cnYWy08HnrSRWgi1HDC9Q7+vpl9AmTmxrqhXQY
FAIhAMDaTZmcViQLCq9ZuVqg9poYYSMEczl2oBdmNNlpOp4F
-----END CERTIFICATE-----
"""
ROOT_DER = base64.b64decode("".join(ROOT_PEM.split("-----")[2].split()))


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
