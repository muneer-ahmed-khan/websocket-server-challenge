import asyncio
import struct
import unittest

from server import (
    BINARY, CLOSE, CONT, PING, PONG, TEXT, Server, encode, read_header,
)

REQUEST = (
    b"GET /chat HTTP/1.1\r\nHost: localhost\r\nuPgRaDe: WebSocket\r\n"
    b"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)


def masked(opcode, payload=b"", final=True):
    key = bytes.fromhex("37 fa 21 3d")
    prefix = bytearray(encode(opcode, payload)[:(2 if len(payload) <= 125 else 4
                                                if len(payload) <= 65_535 else 10)])
    if not final:
        prefix[0] &= 127
    prefix[1] |= 128
    return bytes(prefix) + key + bytes(byte ^ key[i % 4] for i, byte in enumerate(payload))


class WebSocketTests(unittest.IsolatedAsyncioTestCase):
    async def start(self, **settings):
        settings.setdefault("ping_interval", 0)
        self.server = Server(**settings)
        listener = await self.server.listen("127.0.0.1", 0)
        self.addAsyncCleanup(listener.wait_closed)
        self.addCleanup(listener.close)
        self.port = listener.sockets[0].getsockname()[1]

    async def connect(self, request=REQUEST, *, extra=b"", status=b"101"):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)

        async def cleanup():
            writer.close()
            await writer.wait_closed()

        self.addAsyncCleanup(cleanup)
        writer.write(request + extra)
        response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
        self.assertTrue(response.startswith(b"HTTP/1.1 " + status), response)
        return reader, writer, response

    async def frame(self, reader):
        async def read():
            header = await read_header(reader)
            self.assertTrue(header.final)
            self.assertFalse(header.masked)
            self.assertEqual(header.reserved, 0)
            return header.opcode, await reader.readexactly(header.length)
        return await asyncio.wait_for(read(), 2)

    async def closed(self, reader, code):
        self.assertEqual(await self.frame(reader), (CLOSE, struct.pack("!H", code)))
        self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")

    async def test_handshake(self):
        await self.start()
        for request, status in (
            (b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", b"400"),
            (REQUEST.replace(b"Version: 13", b"Version: 8"), b"426"),
            (REQUEST.replace(b"dGhlIHNhbXBsZSBub25jZQ==", b"bad"), b"400"),
            (REQUEST.replace(b"GET", b"POST"), b"400"),
        ):
            with self.subTest(status=status, request=request):
                reader, _, response = await self.connect(request, status=status)
                if status == b"426":
                    self.assertIn(b"Sec-WebSocket-Version: 13\r\n", response)
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
        reader, _, response = await self.connect(extra=masked(TEXT, b"first"))
        self.assertIn(b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", response)
        self.assertEqual(await self.frame(reader), (TEXT, b"first"))

    async def test_wire_header_and_encoding(self):
        for wire, opcode, is_masked, length in (
            ("81 85", TEXT, True, 5), ("82 7e 01 00", BINARY, False, 256),
            ("82 7f 00 00 00 00 00 01 00 00", BINARY, False, 65_536),
        ):
            reader = asyncio.StreamReader()
            reader.feed_data(bytes.fromhex(wire))
            header = await read_header(reader)
            self.assertEqual((header.final, header.opcode, header.masked, header.length),
                             (True, opcode, is_masked, length))
        self.assertEqual(encode(TEXT, b"Hello"), bytes.fromhex("81 05 48 65 6c 6c 6f"))

    async def test_echo_over_split_tcp_reads_and_all_lengths(self):
        await self.start()
        reader, writer, _ = await self.connect()
        for byte in bytes.fromhex("81 85 37 fa 21 3d 7f 9f 4d 51 58"):
            writer.write(bytes([byte]))
            await asyncio.sleep(0.002)
        self.assertEqual(await self.frame(reader), (TEXT, b"Hello"))
        for length in (0, 125, 126, 200, 65_535, 65_536, 70_000):
            with self.subTest(length=length):
                payload = (bytes(range(256)) * 274)[:length]
                writer.write(masked(BINARY, payload))
                self.assertEqual(await self.frame(reader), (BINARY, payload))

    async def test_fragmentation_control_frames_and_utf8(self):
        await self.start()
        reader, writer, _ = await self.connect()
        writer.write(masked(PONG, b"unsolicited") + masked(TEXT, b"Hel", False)
                     + masked(PING, b"Hello") + masked(CONT, b"lo"))
        self.assertEqual(await self.frame(reader), (PONG, b"Hello"))
        self.assertEqual(await self.frame(reader), (TEXT, b"Hello"))
        writer.write(masked(TEXT, b"\xce", False) + masked(CONT, b"\xba"))
        self.assertEqual(await self.frame(reader), (TEXT, "κ".encode()))
        writer.write(masked(TEXT, "κόσμε".encode()))
        self.assertEqual(await self.frame(reader), (TEXT, "κόσμε".encode()))
        writer.write(masked(CLOSE, b"\x03\xe8"))
        await self.closed(reader, 1000)

    async def test_protocol_errors(self):
        await self.start()
        for wire, code in (
            (encode(TEXT, b"unmasked"), 1002),
            (bytes.fromhex("c1 80"), 1002), (bytes.fromhex("83 80"), 1002),
            (masked(PING, b"", False), 1002), (masked(PING, b"x" * 126), 1002),
            (masked(CONT), 1002), (masked(TEXT, b"first", False) + masked(BINARY), 1002),
            (masked(CLOSE, b"x"), 1002), (masked(CLOSE, b"\x03\xed"), 1002),
            (masked(CLOSE, b"\x03\xe8\xff"), 1007), (masked(TEXT, b"\xce\xba\xff"), 1007),
            (bytes.fromhex("81 fe 00 7d"), 1002),
            (bytes.fromhex("82 ff 80 00 00 00 00 00 00 00"), 1002),
            (masked(TEXT, b"\xffremaining")[:7], 1007),
        ):
            with self.subTest(header=wire[:10].hex(), code=code):
                reader, writer, _ = await self.connect()
                writer.write(wire)
                await self.closed(reader, code)

    async def test_message_limits(self):
        await self.start(max_message_size=1024)
        for wire in (
            masked(BINARY, b"x" * 2000)[:4],
            b"\x82\xff" + struct.pack("!Q", 5 * 1024**3),
            masked(TEXT, b"x" * 1024, False) + masked(CONT, b"x")[:2],
        ):
            reader, writer, _ = await self.connect()
            writer.write(wire)
            await self.closed(reader, 1009)

    async def test_keepalive_requires_matching_pong(self):
        await self.start(ping_interval=0.07, pong_timeout=0.07)
        reader, writer, _ = await self.connect()
        for _ in range(2):
            opcode, payload = await self.frame(reader)
            self.assertEqual(opcode, PING)
            writer.write(masked(PONG, payload))
        opcode, _ = await self.frame(reader)
        self.assertEqual(opcode, PING)
        writer.write(masked(PONG, b"wrong-payload"))
        await self.closed(reader, 1001)

    async def test_chat_broadcast_excludes_sender(self):
        await self.start(chat=True)
        sender, writer, _ = await self.connect()
        first, _, _ = await self.connect()
        second, _, _ = await self.connect()
        writer.write(masked(TEXT, b"hello") + masked(PING, b"check"))
        self.assertEqual(await self.frame(sender), (PONG, b"check"))
        for peer in (first, second):
            self.assertEqual(await self.frame(peer), (TEXT, b"hello"))

        messages = [f"message {index}".encode() for index in range(200)]
        writer.write(b"".join(masked(TEXT, message) for message in messages))
        for message in messages:
            self.assertEqual(await self.frame(first), (TEXT, message))
            self.assertEqual(await self.frame(second), (TEXT, message))

    async def test_concurrent_clients_recover_from_abrupt_disconnects(self):
        await self.start()
        peers = await asyncio.gather(*(self.connect() for _ in range(100)))

        async def echo(peer):
            reader, writer, _ = peer
            writer.write(masked(TEXT, b"still connected"))
            self.assertEqual(await self.frame(reader), (TEXT, b"still connected"))

        await asyncio.gather(*(echo(peer) for peer in peers))
        for _, writer, _ in peers[:50]:
            writer.transport.abort()
        async with asyncio.timeout(2):
            while len(self.server.peers) != 50:
                await asyncio.sleep(0.01)
        await asyncio.gather(*(echo(peer) for peer in peers[50:]))
