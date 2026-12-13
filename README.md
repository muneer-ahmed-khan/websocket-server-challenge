# WebSocket Server from Scratch

[![Checks](https://github.com/muneer-ahmed-khan/websocket-server-challenge/actions/workflows/checks.yml/badge.svg)](https://github.com/muneer-ahmed-khan/websocket-server-challenge/actions/workflows/checks.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A WebSocket echo server and broadcast chat built directly on TCP with Python’s standard library for John Crickett’s Coding Challenge #150. The server implements the HTTP upgrade, masking, extended payload lengths, fragmentation, incremental UTF-8 validation, control frames, closing, and keepalive. [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)

## Run locally

Requires Python 3.11 or newer. The server has no runtime dependencies.

```sh
git clone https://github.com/muneer-ahmed-khan/websocket-server-challenge.git
cd websocket-server-challenge
python3 server.py
```

In a second terminal, run `websocat ws://127.0.0.1:9001/` and type a message to see the echo.

For chat, stop the echo server and start `python3 server.py --chat`, open [chat.html](chat.html) in two tabs, and click **Connect** in each. The server sends a text message to every other connected client. The page adds the sender’s own message to its log locally.

| Option | Default | Purpose |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `9001` | TCP port |
| `--chat` | Off | Broadcast text to other connected clients |
| `--max-message-size` | `1048576` | Maximum data frame and reassembled message size in bytes |
| `--ping-interval` | `30` | Idle seconds before sending a ping. Use 0 to disable. |
| `--pong-timeout` | `10` | Seconds to receive the matching pong |

## How it works

- The server reads the upgrade request through the blank line. Bytes already read after the request remain in the stream for the frame parser.
- It validates the frame header before reading the masking key or payload. An oversized frame or fragmented message gets close code 1009 as soon as its length is known.
- Text uses an incremental UTF-8 decoder across TCP reads and fragments. Control frames can run between fragments without clearing message state.
- Each connection runs in its own asyncio task. Chat uses a bounded outbound queue per recipient so a client that stops reading cannot hold up the others.

## Verify

```sh
python3 -B -m unittest -v
```

The tests use raw loopback TCP and include the RFC sample, malformed frames, a 5 GiB declared length with no payload, and 100 concurrent connections with 50 abrupt disconnects.

To run the challenge’s Autobahn cases, start the echo server with `python3 server.py --host 0.0.0.0` so Docker can reach it. In another terminal, from this directory:

```sh
mkdir -p reports
docker run --rm --platform linux/amd64 \
  -v "${PWD}/config:/config:ro" \
  -v "${PWD}/reports:/reports" \
  --add-host=host.docker.internal:host-gateway \
  crossbario/autobahn-testsuite \
  wstest -m fuzzingclient -s /config/fuzzingclient.json
```

The official Autobahn 25.10.1 run recorded 244 passes, three informational cases, and zero failures across 247 selected cases. Open `reports/servers/index.html` after the run to inspect the results.

The same case selection can be run on macOS without Docker using [Kosoku](https://pypi.org/project/kosoku/), which runs the Autobahn case files. Start the default echo server, then run:

```sh
uvx --from kosoku==0.1.0 kosoku -m fuzzingclient -p 4 -o reports/native \
  -i '1.*' -i '2.*' -i '3.*' -i '4.*' -i '5.*' -i '6.*' -i '7.*' -i '10.*' \
  127.0.0.1:9001
```

The native run returned the same results. Its report is written to `reports/native/index.html`.

## Dev container

```sh
docker build -t websocket-server:dev .
docker run --rm -p 127.0.0.1:9001:9001 websocket-server:dev
```

The [dev workflow](https://github.com/muneer-ahmed-khan/websocket-server-challenge/actions/workflows/dev.yml) builds the image from the `dev` branch, checks a real WebSocket echo, and uploads the image. Extract the downloaded artifact and use `docker load -i websocket-server-dev.tar.gz` to load it locally.

The server uses plain WebSockets and chat messages are forwarded in memory. For a hosted service, terminate TLS at a WebSocket-capable reverse proxy and configure access for your intended audience.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). Open an [issue](https://github.com/muneer-ahmed-khan/websocket-server-challenge/issues) for a reproducible bug or use [Discussions](https://github.com/muneer-ahmed-khan/websocket-server-challenge/discussions) to talk through a larger change. Documentation, protocol test cases, and interoperability checks are good places to start.

[MIT License](LICENSE)
