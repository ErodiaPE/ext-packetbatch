--TEST--
packetbatch_decode decrypts, decompresses and unframes batches identically to PHP
--EXTENSIONS--
packetbatch
--FILE--
<?php
$key = random_bytes(32);
$iv = substr($key, 0, 12) . "\x00\x00\x00\x02";

$enc = new PacketBatchEncryptor($key, $iv);
$dec = new PacketBatchDecryptor($key, $iv);

$p1 = "hello";
$p2 = str_repeat("world!", 80);
$p3 = "\x90" . random_bytes(64);

// 1. Compressed + encrypted roundtrip
$encoded = packetbatch_encode([0 => [$p1, $p2, $p3]], [0 => $enc], 7, 16);
$decoded = packetbatch_decode($encoded[0], $dec, true, 0, 8 * 1024 * 1024, 500);
var_dump($decoded === [$p1, $p2, $p3]);

// 2. Uncompressed (TYPE_NONE) + encrypted roundtrip (counter increments)
$encoded2 = packetbatch_encode([0 => [$p1]], [0 => $enc], 7, 256);
$decoded2 = packetbatch_decode($encoded2[0], $dec, true, 0, 8 * 1024 * 1024, 500);
var_dump($decoded2 === [$p1]);

// 3. Plaintext compressed roundtrip
$encoded3 = packetbatch_encode([0 => [$p2, $p3]], [0 => null], 7, 16);
$decoded3 = packetbatch_decode($encoded3[0], null, true, 0, 8 * 1024 * 1024, 500);
var_dump($decoded3 === [$p2, $p3]);

// 4. Compression disabled roundtrip
$raw = "\x05hello\x03abc";
$decoded4 = packetbatch_decode($raw, null, false, 0, 8 * 1024 * 1024, 500);
var_dump($decoded4 === ["hello", "abc"]);

// 5. Corrupted checksum throws code 1
$bad = $encoded2[0];
$bad[strlen($bad) - 1] = chr(ord($bad[strlen($bad) - 1]) ^ 0xff);
try {
	packetbatch_decode($bad, new PacketBatchDecryptor($key, $iv), true, 0, 8 * 1024 * 1024, 500);
	echo "FAIL checksum\n";
} catch (Exception $e) {
	echo "checksum:" . $e->getCode() . "\n";
}

// 6. Hard limit throws code 5
$many = array_fill(0, 10, "a");
$encMany = packetbatch_encode([0 => $many], [0 => null], 7, null);
try {
	packetbatch_decode($encMany[0], null, true, 0, 8 * 1024 * 1024, 5);
	echo "FAIL limit\n";
} catch (Exception $e) {
	echo "limit:" . $e->getCode() . "\n";
}

// 7. Max decompression size exceeded throws code 4
$big = str_repeat("A", 10000);
$encBig = packetbatch_encode([0 => [$big]], [0 => null], 7, 16);
try {
	packetbatch_decode($encBig[0], null, true, 0, 1024, 500);
	echo "FAIL maxsize\n";
} catch (Exception $e) {
	echo "maxsize:" . $e->getCode() . "\n";
}

// 8. Truncated varint/buffer throws code 6
try {
	packetbatch_decode("\xff\x05abc", null, true, 0, 8 * 1024 * 1024, 500);
	echo "FAIL trunc\n";
} catch (Exception $e) {
	echo "trunc:" . $e->getCode() . "\n";
}

// 9. Unexpected compression type throws code 3
try {
	packetbatch_decode("\x01abc", null, true, 0, 8 * 1024 * 1024, 500);
	echo "FAIL type\n";
} catch (Exception $e) {
	echo "type:" . $e->getCode() . "\n";
}

// 10. maxDecompressionSize == 0 throws ValueError
try {
	packetbatch_decode("\xff\x01a", null, true, 0, 0, 500);
	echo "FAIL maxsize0\n";
} catch (ValueError $e) {
	echo "maxsize0:ok\n";
}
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
checksum:1
limit:5
maxsize:4
trunc:6
type:3
maxsize0:ok
