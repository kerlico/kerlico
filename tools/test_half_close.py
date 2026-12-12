"""Isolated regression checks for the shared SS2022 and Hy2 half-close probe."""

import contextlib
import io
import socket
import unittest
from unittest import mock

import verify_hy2 as hy2


REQUEST = b"request with a write close"
ANSWER = b"after FIN: " + REQUEST


class HalfCloseTest(unittest.TestCase):
    def test_loopback(self):
        def direct(_, host, port):
            return socket.create_connection((host, port), timeout=2), None

        with mock.patch.object(hy2.fixtures, "socks_connect", direct):
            hy2.tcp_half_close(0, "loopback")

    def probe(self, *, upload=(REQUEST, b""), reply=(b"",), allow=True, pending=False,
              connect_error=None, shutdown_error=None, accept_error=None):
        client, origin = mock.MagicMock(), mock.MagicMock()
        client.recv.side_effect = reply
        client.shutdown.side_effect = shutdown_error
        origin.recv.side_effect = upload
        output = io.StringIO()
        with mock.patch.object(socket, "create_server") as listen, \
                mock.patch.object(hy2.fixtures, "socks_connect", side_effect=connect_error,
                                  return_value=(client, None)), \
                mock.patch.object(hy2.select, "select", return_value=([client] if pending else [], [], [])), \
                contextlib.redirect_stdout(output):
            accept = listen.return_value.__enter__.return_value.accept
            accept.side_effect = accept_error
            accept.return_value = (origin, None)
            hy2.tcp_half_close(0, "sample", allow_lost_half_close=allow)
        return output.getvalue()

    def test_setup_errors_always_fail(self):
        for stage, options in [
            ("SOCKS CONNECT", {"connect_error": hy2.fixtures.Failure("rejected")}),
            ("client upload", {"shutdown_error": ConnectionResetError()}),
            ("origin accept", {"accept_error": socket.timeout()}),
        ]:
            with self.subTest(stage=stage), self.assertRaisesRegex(hy2.fixtures.Failure, stage):
                self.probe(**options)

    def test_missing_half_close_requires_a_complete_upload_and_an_explicit_exception(self):
        for upload in [(b"",), (REQUEST[:-1], b""), (b"x" * len(REQUEST),), (REQUEST, b"x")]:
            with self.subTest(upload=upload), self.assertRaises(hy2.fixtures.Failure):
                self.probe(upload=upload)
        for options in [{}, {"reply": (ConnectionResetError(),)}, {"upload": (REQUEST, socket.timeout())}]:
            with self.subTest(options=options):
                self.assertIn("OBSERVED sample", self.probe(**options))
                with self.assertRaises(hy2.HalfCloseUnavailable):
                    self.probe(allow=False, **options)

    def test_wrong_partial_or_extra_data_and_missing_final_fin_always_fail(self):
        for reply in [(b"x",), (b"a", b"fter", b""), (b"a", socket.timeout()),
                      (b"a", ANSWER[1:], b"x"), (b"a", ANSWER[1:], socket.timeout())]:
            with self.subTest(reply=reply), self.assertRaises(hy2.fixtures.Failure):
                self.probe(reply=reply)
        with self.assertRaisesRegex(hy2.fixtures.Failure, "unexpected response data"):
            self.probe(upload=(REQUEST, socket.timeout()), reply=(b"x",), pending=True)
        self.assertEqual(self.probe(reply=(b"a", ANSWER[1:4], ANSWER[4:], b"")), "")


if __name__ == "__main__":
    unittest.main()
