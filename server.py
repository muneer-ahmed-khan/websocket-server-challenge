import argparse
import asyncio
import base64
import binascii
import codecs
import hashlib
import logging
import math
import re
import secrets
import struct
from dataclasses import dataclass

CONT, TEXT, BINARY, CLOSE, PING, PONG = 0, 1, 2, 8, 9, 10
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HANDSHAKE_LIMIT = 16_384
WRITE_TIMEOUT = 5


class ProtocolError(Exception):
    def __init__(self, code=1002):
        self.code = code


def accept_key(key):
    return base64.b64encode(hashlib.sha1(key + GUID).digest())


def handshake(request):
    first, *lines = request[:-4].split(b"\r\n")
    parts = first.split(b" ")
    if len(parts) != 3 or parts[0] != b"GET" or not parts[1] or parts[2] != b"HTTP/1.1":
        return b"400 Bad Request", b""
    headers = {}
    for line in lines:
        name, separator, value = line.partition(b":")
        if not separator or not TOKEN.fullmatch(name):
            return b"400 Bad Request", b""
        headers.setdefault(name.lower(), []).append(value.strip(b" \t"))

    def has_token(name, token):
        return any(part.strip().lower() == token
                   for value in headers.get(name, []) for part in value.split(b","))

    keys = headers.get(b"sec-websocket-key", [])
    versions = headers.get(b"sec-websocket-version", [])
    if (not has_token(b"upgrade", b"websocket") or
            not has_token(b"connection", b"upgrade") or
            len(keys) != 1 or len(versions) != 1 or
            len(headers.get(b"host", [])) != 1 or not headers[b"host"][0]):
        return b"400 Bad Request", b""
    try:
        if len(base64.b64decode(keys[0], validate=True)) != 16:
            return b"400 Bad Request", b""
    except binascii.Error:
        return b"400 Bad Request", b""
    if not re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})", versions[0]) or int(versions[0]) > 255:
        return b"400 Bad Request", b""
    if versions[0] != b"13":
        return b"426 Upgrade Required", b"Sec-WebSocket-Version: 13\r\n"
    return (b"101 Switching Protocols", b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept_key(keys[0]) + b"\r\n")


@dataclass(frozen=True)
class Header:
    final: bool
    reserved: int
    opcode: int
    masked: bool
    length: int


async def read_header(reader, *, client=False):
    first, second = await reader.readexactly(2)
    final, reserved, opcode = bool(first & 128), first & 112, first & 15
    masked, length = bool(second & 128), second & 127
    if client and (reserved or not masked or opcode not in (CONT, TEXT, BINARY, CLOSE, PING, PONG)
                   or (opcode >= CLOSE and (not final or length > 125))):
        raise ProtocolError()
    if length >= 126:
        width = 2 if length == 126 else 8
        minimum = 126 if width == 2 else 65_536
        length = int.from_bytes(await reader.readexactly(width), "big")
        if not minimum <= length < 2**63:
            raise ProtocolError()
    return Header(final, reserved, opcode, masked, length)


def unmask(payload, key):
    result = bytearray(payload)
    for index, byte in enumerate(key):
        table = bytes(value ^ byte for value in range(256))
        result[index::4] = result[index::4].translate(table)
    return bytes(result)


def encode(opcode, payload=b""):
    size = len(payload)
    if size <= 125:
        length = bytes([size])
    elif size <= 65_535:
        length = struct.pack("!BH", 126, size)
    else:
        length = struct.pack("!BQ", 127, size)
    return b"".join((bytes([128 | opcode]), length, payload))


def close_reply(payload):
    if len(payload) == 1:
        raise ProtocolError()
    if payload:
        code = int.from_bytes(payload[:2], "big")
        if not (1000 <= code <= 1003 or 1007 <= code <= 1011 or 3000 <= code <= 4999):
            raise ProtocolError()
        payload[2:].decode("utf-8")
    return payload


class Peer:
    def __init__(self, server, reader, writer):
        self.server = server
        self.reader = reader
        self.writer = writer
        self.fragment_opcode = None
        self.fragments = bytearray()
        self.decoder = None
        self.closed = False
        self.last_input = asyncio.get_running_loop().time()
        self.pending_ping = None
        self.pong = asyncio.Event()
        self.outbox = asyncio.Queue(maxsize=64)
        self.queued_bytes = 0

    async def send(self, frame):
        if not self.closed:
            # Each write is a complete frame and runs before the coroutine yields.
            self.writer.write(frame)
            async with asyncio.timeout(WRITE_TIMEOUT):
                await self.writer.drain()

    def enqueue(self, frame):
        max_queued = max(65_536, self.server.max_message_size + 10)
        if self.closed:
            return
        if self.outbox.full() or self.queued_bytes + len(frame) > max_queued:
            self.writer.close()
            return
        self.outbox.put_nowait(frame)
        self.queued_bytes += len(frame)

    async def send_chat(self):
        try:
            while True:
                frame = await self.outbox.get()
                self.queued_bytes -= len(frame)
                await self.send(frame)
        except OSError:
            self.writer.close()

    async def close(self, payload):
        if self.closed:
            return
        self.closed = True
        self.writer.write(encode(CLOSE, payload))
        await asyncio.wait_for(self.writer.drain(), WRITE_TIMEOUT)
        self.writer.close()

    async def keepalive(self):
        loop = asyncio.get_running_loop()
        try:
            while True:
                delay = self.server.ping_interval - (loop.time() - self.last_input)
                if delay > 0:
                    await asyncio.sleep(delay)
                    continue
                self.pending_ping = secrets.token_bytes(8)
                self.pong.clear()
                await self.send(encode(PING, self.pending_ping))
                try:
                    await asyncio.wait_for(self.pong.wait(), self.server.pong_timeout)
                except TimeoutError:
                    await self.close(struct.pack("!H", 1001))
                    return
        except OSError:
            self.writer.close()

    async def receive(self):
        header = await read_header(self.reader, client=True)
        opcode = header.opcode
        if opcode < CLOSE:
            if (opcode == CONT) != (self.fragment_opcode is not None):
                raise ProtocolError()
            if len(self.fragments) + header.length > self.server.max_message_size:
                raise ProtocolError(1009)
        key = await self.reader.readexactly(4)
        if opcode == TEXT or (opcode == CONT and self.fragment_opcode == TEXT):
            payload = await self.read_text(header, key)
        else:
            payload = unmask(await self.reader.readexactly(header.length), key)
        self.last_input = asyncio.get_running_loop().time()
        if opcode == CLOSE:
            await self.close(close_reply(payload))
        elif opcode == PING:
            await self.send(encode(PONG, payload))
        elif opcode == PONG:
            if payload == self.pending_ping:
                self.pending_ping = None
                self.pong.set()
        else:
            await self.message(header, payload)

    async def read_text(self, header, key):
        if self.decoder is None:
            self.decoder = codecs.getincrementaldecoder("utf-8")()
        payload = bytearray()
        while len(payload) < header.length:
            chunk = await self.reader.read(min(65_536, header.length - len(payload)))
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(payload), header.length)
            offset = len(payload) % 4
            decoded = unmask(chunk, key[offset:] + key[:offset])
            self.decoder.decode(decoded, final=False)
            payload.extend(decoded)
            self.last_input = asyncio.get_running_loop().time()
        if header.final:
            self.decoder.decode(b"", final=True)
        return payload

    async def message(self, header, payload):
        opcode = self.fragment_opcode if header.opcode == CONT else header.opcode
        if not header.final:
            self.fragment_opcode = opcode
            self.fragments.extend(payload)
            return
        if header.opcode == CONT:
            self.fragments.extend(payload)
            payload = bytes(self.fragments)
            self.fragments.clear()
        self.fragment_opcode = self.decoder = None
        if not self.server.chat:
            await self.send(encode(opcode, payload))
        elif opcode == TEXT:
            frame = encode(TEXT, payload)
            for peer in self.server.peers:
                if peer is not self:
                    peer.enqueue(frame)
            # Buffered reads can complete without yielding to the chat writers.
            await asyncio.sleep(0)


class Server:
    def __init__(self, *, chat=False, max_message_size=1_048_576,
                 ping_interval=30, pong_timeout=10):
        self.chat = chat
        self.max_message_size = max_message_size
        self.ping_interval = ping_interval
        self.pong_timeout = pong_timeout
        self.peers = set()

    async def handle(self, reader, writer):
        peer = Peer(self, reader, writer)
        tasks = []
        address = writer.get_extra_info("peername")
        try:
            try:
                request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
                status, headers = handshake(request)
            except (asyncio.LimitOverrunError, TimeoutError):
                status, headers = b"400 Bad Request", b""
            if status != b"101 Switching Protocols":
                headers += b"Connection: close\r\nContent-Length: 0\r\n"
            await peer.send(b"HTTP/1.1 " + status + b"\r\n" + headers + b"\r\n")
            if status != b"101 Switching Protocols":
                return
            self.peers.add(peer)
            logging.info("Connected %s", address)
            if self.chat:
                tasks.append(asyncio.create_task(peer.send_chat()))
            if self.ping_interval:
                tasks.append(asyncio.create_task(peer.keepalive()))
            try:
                while not peer.closed:
                    await peer.receive()
            except ProtocolError as error:
                await peer.close(struct.pack("!H", error.code))
            except UnicodeDecodeError:
                await peer.close(struct.pack("!H", 1007))
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            if peer in self.peers:
                self.peers.discard(peer)
                logging.info("Disconnected %s", address)
            peer.closed = True
            writer.close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            try:
                await asyncio.wait_for(writer.wait_closed(), WRITE_TIMEOUT)
            except OSError:
                writer.transport.abort()

    async def listen(self, host, port):
        return await asyncio.start_server(self.handle, host, port, limit=HANDSHAKE_LIMIT)


async def run(args):
    server = Server(chat=args.chat, max_message_size=args.max_message_size,
                    ping_interval=args.ping_interval, pong_timeout=args.pong_timeout)
    async with await server.listen(args.host, args.port) as listener:
        for sock in listener.sockets:
            logging.info("Listening on %s", sock.getsockname())
        await listener.serve_forever()


def main():
    parser = argparse.ArgumentParser(description="WebSocket echo and chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9001)
    parser.add_argument("--chat", action="store_true")
    parser.add_argument("--max-message-size", type=int, default=1_048_576)
    parser.add_argument("--ping-interval", type=float, default=30,
                        help="idle seconds before ping, or 0 to disable")
    parser.add_argument("--pong-timeout", type=float, default=10)
    args = parser.parse_args()
    if not 0 <= args.port <= 65_535 or args.max_message_size < 1:
        parser.error("expected a port from 0 to 65535 and a positive message size")
    if (not math.isfinite(args.ping_interval) or args.ping_interval < 0 or
            not math.isfinite(args.pong_timeout) or args.pong_timeout <= 0):
        parser.error("expected a nonnegative ping interval and a positive pong timeout")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
