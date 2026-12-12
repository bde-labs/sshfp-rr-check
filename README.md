An SSHFP line is two numbers and hex, and a SHA-1 fingerprint is 40 hex digits.

![Checks](https://github.com/bde-labs/sshfp-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/sshfp-rr-check sshfp-rr-check samples/clean-sshfp.txt
pipx install git+https://github.com/bde-labs/sshfp-rr-check
python3 -B -m sshfp_rr_check samples/clean-sshfp.txt
```

The last command prints:

```text
algorithm 2 DSA
fp-type 1 SHA-1
hex-digits 40
```

## What it checks

The checker reads one saved SSHFP presentation line and reports the algorithm, fingerprint type, hex digit count, and findings. Number 2 is DSA. Type 1 is 40 hex digits and type 2 is 64, because those are the published example lengths. RFC 1035 section 5.1 was re-read: only tab and space are removed from the fingerprint field. One pair of parentheses may wrap the fingerprint on the same line.

## Scope and non-goals

The tool does not query DNS, open a connection, or hash a key. A SHA-256 of the RFC 7479 example key body matches the 64-digit example. Held erratum 6621 is not a change to the RFC text, and rejected erratum 6267 is not applied. Owner names, TTLs, classes, comments, and multiline records are outside the input format.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` from the project directory.
