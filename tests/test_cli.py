import contextlib
import importlib
import io
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from sshfp_rr_check.cli import evaluate_bytes, main
from sshfp_rr_check.hygiene import project_tree_problem


CLEAN = "algorithm 2 DSA\nfp-type 1 SHA-1\nhex-digits 40\n"
BAD = "algorithm 2 DSA\nfp-type 1 SHA-1\nhex-digits 2\nerror bad-length\n"
HEX40 = "ab" * 20
HEX64 = "cd" * 32


class CheckerTests(unittest.TestCase):
    def evaluate(self, text):
        return evaluate_bytes(text.encode("utf-8"))

    def structural(self, text, error):
        self.assertEqual(self.evaluate(text), (1, "error " + error + "\n", ""))

    def call_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_clean_sample(self):
        self.assertEqual(self.evaluate("SSHFP 2 1 " + HEX40 + "\n"), (0, CLEAN, ""))

    def test_bad_sample(self):
        self.assertEqual(self.evaluate("SSHFP 2 1 ab\n"), (1, BAD, ""))

    def test_sha256_ok(self):
        self.assertEqual(self.evaluate("1 2 " + HEX64), (0, "algorithm 1 RSA\nfp-type 2 SHA-256\nhex-digits 64\n", ""))

    def test_sha256_short(self):
        self.assertIn("error bad-length\n", self.evaluate("1 2 " + HEX40)[1])
        self.assertEqual(self.evaluate("1 2 " + HEX40)[0], 1)

    def test_sha1_long(self):
        self.assertIn("error bad-length\n", self.evaluate("1 1 " + HEX64)[1])
        self.assertEqual(self.evaluate("1 1 " + HEX64)[0], 1)

    def test_algorithm_names(self):
        for number, name in [(1, "RSA"), (2, "DSA"), (3, "ECDSA"), (4, "Ed25519"), (6, "Ed448")]:
            with self.subTest(number=number):
                self.assertEqual(self.evaluate("%s 1 %s" % (number, HEX40)), (0, "algorithm %s %s\nfp-type 1 SHA-1\nhex-digits 40\n" % (number, name), ""))

    def test_ed448_sha256(self):
        self.assertEqual(self.evaluate("sshfp 6 2 " + "ab" * 32), (0, "algorithm 6 Ed448\nfp-type 2 SHA-256\nhex-digits 64\n", ""))

    def test_reserved_algorithm_and_length(self):
        self.assertEqual(self.evaluate("0 1 " + HEX40), (1, "algorithm 0 reserved\nfp-type 1 SHA-1\nhex-digits 40\nerror reserved-algorithm\n", ""))
        self.assertEqual(self.evaluate("0 1 ab"), (1, "algorithm 0 reserved\nfp-type 1 SHA-1\nhex-digits 2\nerror reserved-algorithm\nerror bad-length\n", ""))

    def test_reserved_fp_type(self):
        self.assertEqual(self.evaluate("1 0 aa"), (1, "algorithm 1 RSA\nfp-type 0 reserved\nhex-digits 2\nerror reserved-fp-type\n", ""))

    def test_unassigned_algorithms(self):
        for n in (5, 7, 255):
            self.assertEqual(self.evaluate("%s 1 %s" % (n, HEX40)), (0, "algorithm %s unassigned\nfp-type 1 SHA-1\nhex-digits 40\ninfo unassigned-algorithm\n" % n, ""))

    def test_unknown_fp_type_odd(self):
        self.assertEqual(self.evaluate("1 3 abc"), (0, "algorithm 1 RSA\nfp-type 3 unassigned\nhex-digits 3\ninfo unknown-fp-type\n", ""))

    def test_unknown_fp_type_255(self):
        self.assertEqual(self.evaluate("4 255 aa"), (0, "algorithm 4 Ed25519\nfp-type 255 unassigned\nhex-digits 2\ninfo unknown-fp-type\n", ""))

    def test_unassigned_and_bad_length(self):
        self.assertEqual(self.evaluate("5 1 abcd"), (1, "algorithm 5 unassigned\nfp-type 1 SHA-1\nhex-digits 4\ninfo unassigned-algorithm\nerror bad-length\n", ""))

    def test_both_reserved(self):
        self.assertEqual(self.evaluate("0 0 aa"), (1, "algorithm 0 reserved\nfp-type 0 reserved\nhex-digits 2\nerror reserved-algorithm\nerror reserved-fp-type\n", ""))

    def test_unassigned_and_reserved_type(self):
        self.assertEqual(self.evaluate("5 0 aa"), (1, "algorithm 5 unassigned\nfp-type 0 reserved\nhex-digits 2\ninfo unassigned-algorithm\nerror reserved-fp-type\n", ""))

    def test_leading_zeros(self):
        self.assertEqual(self.evaluate("010 001 " + HEX40), (0, "algorithm 10 unassigned\nfp-type 1 SHA-1\nhex-digits 40\ninfo unassigned-algorithm\n", ""))
        self.assertEqual(self.evaluate("000 1 " + HEX40), self.evaluate("0 1 " + HEX40))

    def test_bad_algorithm(self):
        for text in ("", "  ", "RSA", "SSHFP", "SSHFP RSA", "256 1 aa", "+1 1 aa", "-1 1 aa", "0000 1 aa", "0x1 1 aa", "٣ 1 aa", "OWNER", "SSHFP2", "SSHFP SSHFP"):
            with self.subTest(text=text):
                self.structural(text, "bad-algorithm")

    def test_bad_fp_type(self):
        for text in ("2", "SSHFP 2", "2 256 aa", "2 +1 aa", "2 1ab", "2 1(ab)"):
            with self.subTest(text=text):
                self.structural(text, "bad-fp-type")

    def test_bad_hex(self):
        for text in ("2 1", "2 1 ()", "2 1 zz", "2 1 ab(cd)", "2 1 (ab) cd", "2 1 ab;", "2 1 ab\v", "2 1 ab\f", "2 1 ab\u2028"):
            with self.subTest(text=text):
                self.structural(text, "bad-hex")

    def test_parentheses_and_spaces(self):
        self.assertEqual(self.evaluate("SSHFP 2 1 ( " + " ".join(["ab"] * 20) + " )"), (0, CLEAN, ""))

    def test_uppercase_and_case(self):
        self.assertEqual(self.evaluate("sshfp 2 1 " + HEX40.upper()), (0, CLEAN, ""))
        self.assertEqual(self.evaluate("SSHFP\t2\t1\tab"), (1, BAD, ""))

    def test_extra_line(self):
        for text in ("2 1 ab\n2 1 ab\n", "2 1 ab\r\nmore\n"):
            self.structural(text, "extra-line")
        self.assertEqual(self.evaluate("SSHFP 2 1 " + HEX40 + "\r\n"), (0, CLEAN, ""))
        self.assertEqual(self.evaluate("SSHFP 2 1 " + HEX40 + "\r"), (0, CLEAN, ""))

    def test_encoding(self):
        for data in (b"\0", b"\xff"):
            self.assertEqual(evaluate_bytes(data), (1, "error bad-encoding\n", ""))

    def test_size_caps(self):
        self.assertEqual(evaluate_bytes(b" " * 2048), (1, "error bad-algorithm\n", ""))
        self.assertEqual(evaluate_bytes(b" " * 2049), (1, "error too-large\n", ""))
        self.assertEqual(evaluate_bytes(b"2 3 " + b"a" * 512), (0, "algorithm 2 DSA\nfp-type 3 unassigned\nhex-digits 512\ninfo unknown-fp-type\n", ""))
        self.assertEqual(evaluate_bytes(b"2 3 " + b"a" * 513), (1, "error too-large\n", ""))
        self.assertEqual(evaluate_bytes(b"2 1 " + b"a" * 512), (1, "algorithm 2 DSA\nfp-type 1 SHA-1\nhex-digits 512\nerror bad-length\n", ""))

    def test_marker_hidden(self):
        code, out, err = self.evaluate("1 1 c0ffee" + "a" * 34)
        self.assertEqual(code, 0)
        self.assertNotIn("c0ffee", out + err)

    def test_help_joined_words(self):
        for columns in ("40", "120"):
            with mock.patch.dict("os.environ", {"COLUMNS": columns}):
                for option in ("-h", "--help"):
                    code, out, err = self.call_main([option])
                    self.assertEqual((code, err), (0, ""))
                    self.assertIn("usage: sshfp-rr-check <file>", " ".join(out.split()))

    def test_usage_error_one_line(self):
        for args in ([], ["a", "b"], ["--nope"], [""], ["-"], ["a\nb"], ["a\rb"], ["a\0b"]):
            self.assertEqual(self.call_main(args), (2, "", "sshfp-rr-check: usage error\n"))

    def test_unreadable(self):
        for path in ("missing-file-for-test", "."):
            self.assertEqual(self.call_main([path]), (2, "", "sshfp-rr-check: unreadable\n"))

    def test_module_and_cli_module(self):
        for module in ("sshfp_rr_check", "sshfp_rr_check.cli"):
            result = subprocess.run([sys.executable, "-B", "-m", module, "samples/clean-sshfp.txt"], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, CLEAN, ""))
        result = subprocess.run([sys.executable, "-B", "-c", "import sshfp_rr_check; import sshfp_rr_check.cli"], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))

    def test_fuzz_short_random(self):
        rng = random.Random(2926)
        for _ in range(200):
            data = bytes(rng.randrange(127) for _ in range(rng.randrange(81)))
            code, out, err = evaluate_bytes(data)
            self.assertIn(code, (0, 1))
            self.assertEqual(err, "")
            for line in out.splitlines():
                self.assertTrue(line.startswith(("algorithm ", "fp-type ", "hex-digits ", "info ", "error ")))

    def test_project_tree_is_clean(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.assertIsNone(project_tree_problem(root))

    def test_git_directory_nul_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = os.path.join(tmp, ".git")
            os.mkdir(git_dir)
            with open(os.path.join(git_dir, "index"), "wb") as index:
                index.write(b"\0")
            with open(os.path.join(tmp, "README.md"), "w", encoding="utf-8") as readme:
                readme.write("ok\n")
            self.assertIsNone(project_tree_problem(tmp))

    def test_git_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".git"), "w", encoding="utf-8") as gitfile:
                gitfile.write("gitdir: ../other\n")
            with open(os.path.join(tmp, "README.md"), "w", encoding="utf-8") as readme:
                readme.write("ok\n")
            self.assertIsNone(project_tree_problem(tmp))

    def test_project_file_nul_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "bad.txt"), "wb") as bad:
                bad.write(b"a\0b")
            self.assertEqual(project_tree_problem(tmp), "NUL in: bad.txt")

    def test_git_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "outside")
            os.mkdir(target)
            os.symlink(target, os.path.join(tmp, ".git"), target_is_directory=True)
            self.assertEqual(project_tree_problem(tmp), "forbidden artifact: .git")


if __name__ == "__main__":
    unittest.main()
