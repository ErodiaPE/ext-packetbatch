--TEST--
packetbatch_encode() shares small copied batches without merging different packet sequences
--EXTENSIONS--
packetbatch
zlib
--FILE--
<?php
function stringCopy(string $s) : string{
	return substr($s . "\0", 0, -1);
}

function payloadRefcount(string $s) : int{
	ob_start();
	debug_zval_dump($s);
	preg_match('/refcount\(([0-9]+)\)\s*$/D', ob_get_clean(), $matches);
	return (int) $matches[1];
}

$shared = ["a\0", "b", ""];
$batches = [
	"original" => $shared,
	9 => array_map('stringCopy', $shared),
	"same concatenation" => ["a", "\0b", ""],
	2 => ["b", "a\0", ""],
	"personal" => ["a\0", "c", ""],
	"one fewer packet" => ["a\0", "b"],
	"same identity" => $shared,
];
$expected = [
	"original" => "\x02a\0\x01b\x00",
	9 => "\x02a\0\x01b\x00",
	"same concatenation" => "\x01a\x02\0b\x00",
	2 => "\x01b\x02a\0\x00",
	"personal" => "\x02a\0\x01c\x00",
	"one fewer packet" => "\x02a\0\x01b",
	"same identity" => "\x02a\0\x01b\x00",
];
$encoded = packetbatch_encode($batches, [], 6, 0);
var_dump(array_map(static fn(string $p) => $p[0] === "\0" ? gzinflate(substr($p, 1)) : false, $encoded) === $expected);
var_dump(payloadRefcount($encoded[9]) > payloadRefcount($encoded["personal"]));
var_dump(array_map(static fn(string $p) => substr($p, 1), packetbatch_encode($batches, [], 6, null)) === $expected);

// Different encryptors must still be used once per destination, even when compression is shared.
$first = str_repeat("a", 32);
$second = str_repeat("b", 32);
$iv = str_repeat("i", 16);
$encrypted = packetbatch_encode(
	[$shared, array_map('stringCopy', $shared)],
	[new PacketBatchEncryptor($first, $iv), new PacketBatchEncryptor($second, $iv)],
	6, 0
);
var_dump(packetbatch_decode($encrypted[0], new PacketBatchDecryptor($first, $iv), true, 0, 100, 8) === $shared);
var_dump(packetbatch_decode($encrypted[1], new PacketBatchDecryptor($second, $iv), true, 0, 100, 8) === $shared);
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
