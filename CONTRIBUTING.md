# Contributing

Thank you. Open an issue before a large change, so we can agree on it first. For a security problem, see
[SECURITY.md](SECURITY.md) instead.

## What a change needs

- **Tests.** Every change comes with a test that fails without it. Run the suites of the parts you touched:

      python3 -m unittest discover -s golden -v                   # README and AGENTS.md, end to end
      python3 -m unittest discover -s tools/tests                 # the release scan, the words check, the drift lock
      (cd disc && python3 -m unittest discover -s tests -t .)     # 5 to 20 minutes
      (cd daemon && TRIGPOINT_DISC=$PWD/../disc TPD_DOOR_SRC=$PWD/../door \
          python3 -W ignore -m unittest discover -s tests)
      (cd broker/tests && TRIGPOINT_DISC=$PWD/../../disc TRIGPOINT_DAEMON=$PWD/../../daemon \
          python3 -W ignore -m unittest discover -p 'test_*.py')

  The daemon's, the door's and the broker's READMEs say what their suites need (Node, ports) and how to move their
  ports (`TPD_TEST_PORT_BASE`, `TPB_PORTS`). Tests that need a box (root, test OS users, a built GitHub server,
  harness environments) skip and say so.
- **The spec, for the checker.** A change to the checker's code (`disc/bin/trigpoint-verify` and the modules it
  reads: see `tools/drift_lock.py`) must change `disc/SPEC.md` in the same pull request, or add a line to SPEC.md's
  change log (`disc/SPEC_CHANGES_*.md`) saying why the format is unchanged. CI's drift lock fails otherwise.
- **The door's pin.** A change to anything in `door/`, its README included, changes the folder's tree id, which
  `daemon/deploy/trigpoint-door.pin.json` pins (the box install stops at any other door). Commit the change, then run
  `python3 daemon/tools/repin_door.py` and commit the pin it writes. CI's `repin_door.py --check` fails otherwise.
- **The docs.** If a command's output changes, change the README block that shows it: `golden/` runs README.md and
  AGENTS.md word for word, and `disc/tools/walkthrough_check.sh` runs the disc's walk-through.
- **No dependencies.** The disc, the daemon, the door and the broker use Python's standard library only.
- **Nothing private.** No keys, tokens, `.env` files, host names, addresses or people's names, in code, tests or
  docs. CI runs `tools/scan_release.py`.
- **The words.** CI runs `tools/check_words.py` over the whole tree: the words this project never ships (the list
  is in that file) fail the build, outside the technical phrases it names.

## Licence of contributions

Code is under Apache-2.0 and documents under CC BY 4.0 (LICENSE, LICENSE-docs). By sending a pull request you agree
that your contribution is under the same terms.
