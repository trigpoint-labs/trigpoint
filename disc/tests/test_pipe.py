# SPDX-License-Identifier: Apache-2.0
"""A command's main, called in-process, leaves the caller's SIGPIPE handler as it found it (review n2's hazard: cli.main
set SIGPIPE to its default for good, so a test that called it could be killed by a later write to a closed pipe)."""
import contextlib
import io
import signal
import unittest

from trigpoint_disc import cli, leakprobe, verify, witness


@unittest.skipUnless(hasattr(signal, "SIGPIPE"), "no SIGPIPE on this system")
class PipeHandler(unittest.TestCase):
    def setUp(self):
        self.before = signal.getsignal(signal.SIGPIPE)
        self.addCleanup(signal.signal, signal.SIGPIPE, self.before)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    def run_main(self, main, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                main(argv)
            except SystemExit:
                pass
        return signal.getsignal(signal.SIGPIPE)

    def test_each_command_puts_the_handler_back(self):
        """trigpoint-disc, trigpoint-verify, trigpoint-witness and trigpoint-leakprobe, called in-process, each set
        SIGPIPE to its default only while they run, and put back the handler they found, on a normal return, on an
        error and on an argument error alike."""
        for main, argv in ((cli.main, ["append", "/nonexistent/place", "--type", "x", "--data", "{}"]),
                           (cli.main, ["--version"]),
                           (verify.main, ["/nonexistent/disc"]),
                           (witness.main, ["show", "/nonexistent/state"]),
                           (leakprobe.main, ["--version"])):
            with self.subTest(main=main.__module__, argv=argv):
                self.assertEqual(self.run_main(main, argv), signal.SIG_IGN)

    def test_the_command_still_runs_with_the_default(self):
        """While the body runs the handler is the default, so a closed pipe still ends the command quietly."""
        seen = []
        with verify.quiet_pipe():
            seen.append(signal.getsignal(signal.SIGPIPE))
        self.assertEqual(seen, [signal.SIG_DFL])
        self.assertEqual(signal.getsignal(signal.SIGPIPE), signal.SIG_IGN)


if __name__ == "__main__":
    unittest.main()
