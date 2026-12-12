"""Regression checks for the shared loopback interoperability probes."""

import contextlib
import io
import socket
import unittest
from types import SimpleNamespace
from unittest import mock

import verify_mieru as fixtures
import verify_ss2022_chacha as chacha
import verify_vless_client as vless


METHOD = b"\x05\x00"
BOUND = (b"\x01", b"\x7f\x00\x00\x01", b"\x00\x00")
SUCCESS = (b"\x05", b"\x00", b"\x00", *BOUND)


class RejectionTest(unittest.TestCase):
    def setUp(self):
        self.origin = SimpleNamespace(count=0, server_address=("127.0.0.1", 1234))
        connect = mock.patch.object(socket, "create_connection")
        self.connect = connect.start()
        self.addCleanup(connect.stop)
        self.conn = self.connect.return_value.__enter__.return_value

    def check(self, *reply, early=None):
        self.conn.recv.side_effect = (METHOD, *reply)
        fixtures.expect_bad_credentials(0, self.origin, early_connect_timeout=early)

    def test_rejection_and_early_connect(self):
        self.check(b"\x05", b"\x05\x00", *BOUND)
        self.check(b"")
        self.check(ConnectionResetError())
        self.check(*SUCCESS, b"", early=2)
        self.check(*SUCCESS, ConnectionResetError(), early=2)
        with self.assertRaises(fixtures.Failure):
            self.check(*SUCCESS)
        with self.assertRaises(fixtures.Failure):
            self.check(*SUCCESS, b"x", early=2)

    def test_unavailable_proxy_short_reply_and_timeout_fail(self):
        self.conn.recv.side_effect = [b"\x05\xff"]
        with self.assertRaises(fixtures.Failure):
            fixtures.expect_bad_credentials(0, self.origin)
        with self.assertRaises(fixtures.Failure):
            self.check(b"\x05", b"")
        with self.assertRaisesRegex(fixtures.Failure, "case timeout"):
            self.check(fixtures.Failure("case timeout"))
        with self.assertRaises(socket.timeout):
            self.check(*SUCCESS, socket.timeout(), early=2)
        self.connect.side_effect = ConnectionRefusedError()
        with self.assertRaises(ConnectionRefusedError):
            self.check(b"")

    def test_immediate_close_still_checks_the_origin(self):
        def sent(data):
            if data.startswith(b"\x05\x01\x00\x01"):
                self.origin.count += 1

        self.conn.sendall.side_effect = sent
        with self.assertRaisesRegex(fixtures.Failure, "回显目标"):
            self.check(b"")

    def test_origin_counts_a_connection_without_payload(self):
        conn, server = mock.Mock(), mock.MagicMock()
        conn.recv.return_value = b""
        fixtures.EchoTCP(conn, ("127.0.0.1", 1234), server)
        server.mark.assert_called_once_with()

    def test_http_rejection_allows_immediate_close_or_fragmented_4xx(self):
        for reply in [(b"",), (ConnectionResetError(),),
                      (b"HT", b"TP/1.1", b" 4", b"00 Bad Request\r", b"\nContent-Length: 0\r\n\r\n")]:
            self.conn.recv.side_effect = reply
            fixtures.expect_http_rejection(self.conn)

    def test_http_rejection_requires_a_complete_status_line(self):
        for reply in [(b"HTTP/1.1 4", b""), (b"HTTP/1.1 400", ConnectionResetError()),
                      (b"HTTP/1.1 4\r\n",), (b"HTTP/1.1 4000\r\n",),
                      (b"HTTP/1.1 200 OK\r\n",), (b"HTTP/1.1 400 Bad\n",), (b"x" * 8192,)]:
            self.conn.recv.side_effect = reply
            with self.subTest(prefix=reply[0][:20]), self.assertRaises(fixtures.Failure):
                fixtures.expect_http_rejection(self.conn)
        self.conn.recv.side_effect = [b"HTTP/1.1 4", socket.timeout()]
        with self.assertRaises(socket.timeout):
            fixtures.expect_http_rejection(self.conn)


class DatagramTest(unittest.TestCase):
    def test_outer_udp_peer_is_checked_separately_from_socks_source(self):
        sock = mock.Mock()
        data = b"\0\0\0" + fixtures.encode_address("127.0.0.1", 1234) + b"ok"
        for sender in (("127.0.0.1", 1080), ("::1", 1080, 0, 0)):
            sock.recvfrom.return_value = data, sender
            self.assertEqual(fixtures.receive_datagram(sock, sender[:2]), data)
            for wrong in [(sender[0], 1081), ("127.0.0.2", 1080)]:
                with self.subTest(sender=sender, expected=wrong), self.assertRaises(fixtures.PacketFailure):
                    fixtures.receive_datagram(sock, wrong)


class ChaChaStreamTest(unittest.TestCase):
    def stream(self):
        return chacha.Stream(bytes(range(32)), bytes(range(32, 64)), 20)

    def test_payload_spans_multiple_records_and_short_socket_reads(self):
        for first in (b"", b"a", b"abcdef"):
            tx, rx = self.stream(), self.stream()
            rest = b"abcdef"[len(first):]
            wire = io.BytesIO(b"".join(tx.write_payload(chunk)
                                       for chunk in (rest[:2], rest[2:], b"next") if chunk))
            conn = mock.Mock()
            conn.recv.side_effect = lambda size: wire.read(min(size, 3))
            rx.expect_payload(conn, b"abcdef", first)
            rx.expect_payload(conn, b"next")
            self.assertEqual(wire.read(), b"")

    def test_incorrect_or_incomplete_records_fail(self):
        for chunk in (b"", b"cx", b"bc-extra"):
            wire = io.BytesIO(self.stream().write_payload(chunk))
            conn = mock.Mock()
            conn.recv.side_effect = wire.read
            with self.subTest(chunk=chunk), self.assertRaises(fixtures.Failure):
                self.stream().expect_payload(conn, b"abc", b"a")
        for end, error in [(b"", fixtures.Failure), (socket.timeout(), socket.timeout)]:
            conn.recv.side_effect = [self.stream().write_payload(b"bc")[:3], end]
            with self.assertRaises(error):
                self.stream().expect_payload(conn, b"abc", b"a")


class CarrierTest(unittest.TestCase):
    @mock.patch.object(vless, "os")
    def test_only_missing_datagrams_retry(self, system):
        relay = ("127.0.0.1", 31337)
        tag = system.urandom.return_value = b"t" * 16

        def reply(data, host="127.0.0.1", sender=relay):
            return b"\0\0\0" + fixtures.encode_address(host, 1234) + data + tag, sender

        udp = mock.Mock()
        good = reply(b"ok")
        udp.recvfrom.side_effect = [socket.timeout(), good]
        vless.resend_until_echo(udp, relay, 1234, b"ok")
        self.assertEqual(udp.sendto.call_count, 2)
        for bad in (reply(b"no"), reply(b"ok", "::1"), reply(b"ok", sender=("127.0.0.2", relay[1]))):
            udp.recvfrom.side_effect = [bad, good]
            with self.subTest(bad=bad), self.assertRaises(fixtures.PacketFailure):
                vless.resend_until_echo(udp, relay, 1234, b"ok")

    @mock.patch.object(vless, "os")
    def test_reattach_uses_the_port_of_the_echoed_attempt(self, system):
        import threading

        system.urandom.side_effect = [bytes([n]) * 16 for n in range(3)]
        relay = ("127.0.0.1", 31337)
        origin = SimpleNamespace(lock=threading.Lock(), mark=mock.Mock(), sources={})
        udp = mock.Mock()
        sent = []

        def send(wire, bound):
            self.assertEqual(bound, relay)
            sent.append(wire)
            target, probe = fixtures.unpack_udp(wire)
            self.assertEqual(target, ("127.0.0.1", 1234))
            vless.Recorder((probe, mock.Mock()), ("127.0.0.1", 1000 + len(sent)), origin)

        # Send two probes, then answer the first while the second is already
        # recorded. A subsequent test with the same label must reject that echo.
        def receive(_):
            if len(sent) == 1:
                raise socket.timeout()
            return sent[0], relay

        udp.sendto.side_effect = send
        udp.recvfrom.side_effect = receive
        probe = vless.resend_until_echo(udp, relay, 1234, b"xudp-after")
        self.assertEqual(len(sent), 2)
        self.assertNotEqual(sent[0], sent[1])
        self.assertEqual(vless.recorded_port(origin, probe), 1001)
        with self.assertRaises(fixtures.PacketFailure):
            vless.resend_until_echo(udp, relay, 1234, b"xudp-after")

    def test_cut_requires_the_expected_commands_before_and_after(self):
        import threading

        mux, plain = (bytes(18) + bytes([command]) for command in (3, 2))
        tap = vless.Tap.__new__(vless.Tap)
        tap.lock, tap.live = threading.Lock(), []
        tap.heads = [plain, mux]
        cut = tap.cut()
        with self.assertRaises(fixtures.Failure):
            vless.reattach_commands(tap, 1, cut, "mux")
        tap.heads.append(mux)
        self.assertEqual(vless.reattach_commands(tap, 1, cut, "mux"), (["mux"], ["mux"]))
        with self.assertRaises(fixtures.Failure):
            vless.reattach_commands(tap, 0, 1, "mux")
        tap.heads.append(plain)
        with self.assertRaises(fixtures.Failure):
            vless.reattach_commands(tap, 1, cut, "mux")

    def test_tap_clears_connect_deadline(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(3)
            with contextlib.closing(vless.Tap(listener.getsockname()[1])) as tap:
                with socket.create_connection(("127.0.0.1", tap.port), 3) as client:
                    origin, _ = listener.accept()
                    with origin:
                        origin.settimeout(3)
                        for part in (bytes(17), b"\x50" + bytes(80), b"\x03payload"):
                            client.sendall(part)
                            self.assertEqual(fixtures.exact(origin, len(part)), part)
                        self.assertEqual(tap.commands(), ["mux"])
                        with tap.lock:
                            self.assertIsNone(tap.live[0][1].gettimeout())


if __name__ == "__main__":
    unittest.main()
