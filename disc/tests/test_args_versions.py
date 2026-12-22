# SPDX-License-Identifier: Apache-2.0
"""A subcommand's positionals may come after its options on every supported Python (3.11 and later). Python 3.11's
and 3.12's argparse gave an optional positional its default as soon as an option followed, then refused the
positional after it ("unrecognized arguments"): `trigpoint-witness cosign STATE --key K REQUEST` failed on 3.11 in CI.
trigpoint_disc/_args.py parses each subcommand's arguments intermixed."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from trigpoint_disc import cli, witness  # noqa: E402
from trigpoint_disc._args import parse_subcommand_args  # noqa: E402


class Intermixed(unittest.TestCase):
    def test_witness_cosign_request_after_key(self):
        a = parse_subcommand_args(witness.build_parser(), ["cosign", "S", "--key", "K", "R"])
        self.assertEqual((a.cmd, a.state, a.key, a.request), ("cosign", "S", "K", "R"))
        a = parse_subcommand_args(witness.build_parser(), ["cosign", "S", "--key", "K"])
        self.assertEqual(a.request, "-")                       # the default still holds when it is left out
        a = parse_subcommand_args(witness.build_parser(), ["cosign", "--key", "K", "S", "R"])
        self.assertEqual((a.state, a.request), ("S", "R"))

    def test_witness_trust_both_forms(self):
        a = parse_subcommand_args(witness.build_parser(), ["trust", "S", "--replace", "trigpoint/d/record", "VK"])
        self.assertEqual((a.state, a.origin, a.vkey, a.replace), ("S", "trigpoint/d/record", "VK", True))
        a = parse_subcommand_args(witness.build_parser(), ["trust", "S", "--disc", "D"])
        self.assertEqual((a.state, a.origin, a.vkey, a.disc), ("S", None, None, "D"))

    def test_disc_keygen_dir_after_options(self):
        a = parse_subcommand_args(cli.build_parser(), ["keygen", "--disc", "x", "keys"])
        self.assertEqual((a.cmd, a.dir, a.disc), ("keygen", "keys", "x"))
        a = parse_subcommand_args(cli.build_parser(), ["keygen", "keys", "--disc", "x"])
        self.assertEqual(a.dir, "keys")
        self.assertTrue(callable(a.fn))                        # the subcommand's own defaults are kept

    def test_nested_subcommands_and_top_level_options_parse_as_before(self):
        ap = cli.build_parser()
        a = parse_subcommand_args(ap, ["decision", "caps", "P", "--file", "F.json"])
        self.assertEqual(a.cmd, "decision")
        with self.assertRaises(SystemExit):
            parse_subcommand_args(witness.build_parser(), ["cosign", "S", "--key", "K", "R", "EXTRA"])
