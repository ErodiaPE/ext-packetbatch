# ext-packetbatch

Frames, compresses and encrypts the packets of all PocketMine-MP players in one native call.

- `packetbatch_encode()` handles the send buffers of many sessions. It uses up to 4 threads when there is enough data.
- `PacketBatchEncryptor` holds the encryption state of one session.

PocketMine-MP (ErodiaPE fork) uses the extension when it is loaded and falls back to PHP otherwise. Both give the same results.

## Performance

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
