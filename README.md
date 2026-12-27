# ext-packetbatch

Frames, compresses and encrypts the packets of all PocketMine-MP players in one native call.

- `packetbatch_encode()` handles the send buffers of many sessions. It uses up to 4 threads when there is enough data.
- `packetbatch_broadcast($sessions, $packets)` appends encoded strings to standard PocketMine NetworkSession buffers. It returns false without modifying any buffer when a session is unsupported, so the caller can use the normal PHP loop. Keep this optional fast path in sync with NetworkSession::addToSendBuffer().
- `PacketBatchEncryptor` holds the encryption state of one session.

PocketMine-MP (ErodiaPE fork) uses the extension when it is loaded and falls back to PHP otherwise. Both give the same results.

Workers are created lazily and joined at PHP request shutdown. Each worker retains one libdeflate context for the current level and a framing buffer of up to 1 MiB between calls. Compression scales with unique input bytes and encryption with per-session payload bytes, using one additional worker per 12 KiB up to four threads including the caller. Shared batches are compressed once. Starting with 0.3.2, distinct copies of the same small batch can also share the compression job. Matching checks all packet bytes in order, including packet boundaries, and runs before encryption. The extra lookup is limited to batches of up to 64 packets and 4096 payload bytes that could reach the compression threshold. Each recipient keeps its own encryption state.

## Performance (original 0.1 benchmark)

| Players | PHP | packetbatch |
|---|---|---|
| 20 | 0.23 ms | 0.22 ms |
| 50 | 0.88 ms | 0.88 ms |
| 100 | 2.83 ms | 1.80 ms |
| 200 | 9.76 ms | 5.87 ms |

Time per tick to send movement packets to every player.

Median of 3 runs on Windows, PHP 8.5.14 without JIT.

## Build

Needs libdeflate and OpenSSL 3 (`apt install libdeflate-dev libssl-dev`).

Linux, with the `phpize` of the PHP version that runs the server (thread-safe build):

```
phpize && ./configure && make && make test && make install
```

Then add `extension=packetbatch` to `php.ini`. On Windows, put this folder in `ext/` of the PHP sources and configure with `--enable-packetbatch=shared`.

## License

LGPL-3.0, like PocketMine-MP, which the algorithms come from.
