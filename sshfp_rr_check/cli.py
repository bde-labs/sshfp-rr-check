import sys


ALGORITHMS = {0: "reserved", 1: "RSA", 2: "DSA", 3: "ECDSA", 4: "Ed25519", 6: "Ed448"}
FP_TYPES = {0: "reserved", 1: "SHA-1", 2: "SHA-256"}


def _error(name):
    return 1, "error " + name + "\n", ""


def _number(token):
    if not 1 <= len(token) <= 3 or any(c not in "0123456789" for c in token):
        return None
    value = int(token)
    return value if value <= 255 else None


def _token(line):
    line = line.lstrip(" \t")
    end = 0
    while end < len(line) and line[end] not in " \t":
        end += 1
    return line[:end], line[end:]


def evaluate_bytes(data):
    if len(data) > 2048:
        return _error("too-large")
    if b"\0" in data:
        return _error("bad-encoding")
    try:
        line = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return _error("bad-encoding")
    if line.endswith("\r\n"):
        line = line[:-2]
    elif line.endswith(("\r", "\n")):
        line = line[:-1]
    if "\r" in line or "\n" in line:
        return _error("extra-line")
    token, rest = _token(line)
    if token.lower() == "sshfp" and token.isascii():
        token, rest = _token(rest)
    algorithm = _number(token)
    if algorithm is None:
        return _error("bad-algorithm")
    token, rest = _token(rest)
    fp_type = _number(token)
    if fp_type is None:
        return _error("bad-fp-type")
    fingerprint = rest.strip(" \t")
    if (fingerprint.startswith("(") and fingerprint.endswith(")")
            and fingerprint.count("(") == 1 and fingerprint.count(")") == 1):
        fingerprint = fingerprint[1:-1].strip(" \t")
    fingerprint = fingerprint.replace(" ", "").replace("\t", "")
    if not fingerprint or any(c not in "0123456789abcdefABCDEF" for c in fingerprint):
        return _error("bad-hex")
    if len(fingerprint) > 512:
        return _error("too-large")
    lines = ["algorithm {} {}".format(algorithm, ALGORITHMS.get(algorithm, "unassigned")),
             "fp-type {} {}".format(fp_type, FP_TYPES.get(fp_type, "unassigned")),
             "hex-digits {}".format(len(fingerprint))]
    if algorithm == 0:
        lines.append("error reserved-algorithm")
    elif algorithm not in ALGORITHMS:
        lines.append("info unassigned-algorithm")
    if fp_type == 0:
        lines.append("error reserved-fp-type")
    elif fp_type not in FP_TYPES:
        lines.append("info unknown-fp-type")
    elif len(fingerprint) != {1: 40, 2: 64}[fp_type]:
        lines.append("error bad-length")
    return (1 if any(line.startswith("error ") for line in lines) else 0,
            "\n".join(lines) + "\n", "")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 1 and argv[0] in ("--help", "-h"):
        sys.stdout.write("usage: sshfp-rr-check <file>\n")
        return 0
    if (len(argv) != 1 or not argv[0] or argv[0].startswith("-")
            or any(c in argv[0] for c in "\n\r\0")):
        sys.stderr.write("sshfp-rr-check: usage error\n")
        return 2
    try:
        with open(argv[0], "rb") as source:
            data = source.read(2049)
    except OSError:
        sys.stderr.write("sshfp-rr-check: unreadable\n")
        return 2
    code, out, err = evaluate_bytes(data)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


if __name__ == "__main__":
    sys.exit(main())
