# SPDX-License-Identifier: Apache-2.0
"""One parse for every Python this package supports: a subcommand's positionals may come before, between or after
its options (`cosign STATE --key K REQUEST`). Python 3.13's argparse takes that; 3.11's and 3.12's give an optional
positional its default as soon as an option follows, and then refuse the positional after the option as an
unrecognised argument. So a subcommand's own arguments are parsed with parse_intermixed_args, which reads them the
same way on every version."""
import argparse
import sys


def parse_subcommand_args(ap, argv=None):
    """ap.parse_args(argv), with the subcommand's arguments read intermixed. Anything before the subcommand (the
    top-level --help or --version), no subcommand at all, or a subcommand with subcommands of its own (which
    parse_intermixed_args can't read) goes to ap.parse_args unchanged, so its help and errors are argparse's own."""
    argv = list(sys.argv[1:] if argv is None else argv)
    subs = [a for a in ap._actions if isinstance(a, argparse._SubParsersAction)]
    if len(subs) != 1 or not argv or argv[0] not in subs[0].choices:
        return ap.parse_args(argv)
    sub, name = subs[0], argv[0]
    parser = sub.choices[name]
    if any(isinstance(a, argparse._SubParsersAction) for a in parser._actions):
        return ap.parse_args(argv)
    ns = argparse.Namespace()
    for action in ap._actions:                   # the top level's defaults (none of them read a value here)
        if action.dest is not argparse.SUPPRESS and action.default is not argparse.SUPPRESS:
            setattr(ns, action.dest, action.default)
    setattr(ns, sub.dest, name)
    return parser.parse_intermixed_args(argv[1:], namespace=ns)
