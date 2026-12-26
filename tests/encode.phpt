--TEST--
packetbatch_encode() frames, compresses and encrypts batches
--EXTENSIONS--
packetbatch
zlib
openssl
hash
--FILE--
<?php
function frame(array $packets) : string{
	$result = "";
	foreach($packets as $packet){
		for($n = strlen($packet); $n > 127; $n >>= 7){
			$result .= chr(($n & 127) | 128);
		}
		$result .= chr($n) . $packet;
	}
	return $result;
}
// large enough to use several threads
$batches = $encryptors = $keys = [];
mt_srand(5);
for($i = 0; $i < 60; ++$i){
	$packets = ["", str_repeat("shared", 5000)];
	for($j = $i % 7; $j > 0; --$j){
		$packets[] = str_repeat(pack("V", mt_rand()), mt_rand(1, 3000));
	}
	$batches["s$i"] = $packets;
	$keys["s$i"] = str_pad("key$i", 32, "-");
	$encryptors["s$i"] = $i % 10 === 0 ? null : new PacketBatchEncryptor($keys["s$i"], str_repeat("i", 16));
}
// Alternate a shared, incompressible broadcast with distinct batches on the same ciphers.
$distinct = $batches;
$broadcast = array_fill_keys(array_keys($batches), [random_bytes(2048)]);
$offsets = [];
for($tick = 0; $tick < 10; ++$tick){
	$batches = $tick % 2 === 0 ? $broadcast : $distinct;
	$payloads = packetbatch_encode($batches, $encryptors, 6, 256);
	if(array_keys($payloads) !== array_keys($batches)) echo "Wrong keys\n";
	foreach($payloads as $id => $payload){
		if($encryptors[$id] !== null){
			$offset = $offsets[$id] ?? 0;
			$offsets[$id] = $offset + strlen($payload);
			$plain = substr(openssl_decrypt(str_repeat("\x00", $offset) . $payload, "aes-256-ctr", $keys[$id], OPENSSL_RAW_DATA, str_repeat("i", 16)), $offset);
			$checksum = substr($plain, -8);
			$payload = substr($plain, 0, -8);
			if($checksum !== substr(hash("sha256", pack("P", $tick) . $payload . $keys[$id], true), 0, 8)) echo "Wrong checksum\n";
		}
		if($payload[0] !== "\x00" || gzinflate(substr($payload, 1)) !== frame($batches[$id])) echo "Wrong payload\n";
	}
}
var_dump(bin2hex(packetbatch_encode([["a", "bc"]], [], 6, 256)[0]), bin2hex(packetbatch_encode([["a"]], [], 6, null)[0]));
var_dump(packetbatch_encode([], [], 6, 0));
$plainShared = packetbatch_encode([[str_repeat("z", 512)], [str_repeat("z", 512)]], [null, null], 0, 0);
var_dump($plainShared[0] === $plainShared[1], gzinflate(substr($plainShared[0], 1)) === frame([str_repeat("z", 512)]));
$level12 = packetbatch_encode([[str_repeat("z", 512)]], [], 12, 0)[0];
var_dump($level12[0] === "\x00", gzinflate(substr($level12, 1)) === frame([str_repeat("z", 512)]));
$empty = packetbatch_encode([[]], [], 6, 0)[0];
var_dump($empty[0] === "\x00", gzinflate(substr($empty, 1)) === "");

$e = new PacketBatchEncryptor(str_repeat("k", 32), str_repeat("i", 16));
$direct = $e->encrypt("hello");
$plainDirect = openssl_decrypt($direct, "aes-256-ctr", str_repeat("k", 32), OPENSSL_RAW_DATA, str_repeat("i", 16));
var_dump(substr($plainDirect, 0, 5) === "hello", substr($plainDirect, 5) === substr(hash("sha256", pack("P", 0) . "hello" . str_repeat("k", 32), true), 0, 8));
foreach([
	fn() => new PacketBatchEncryptor("short", str_repeat("i", 16)),
	fn() => new PacketBatchEncryptor(str_repeat("k", 32), "short"),
	fn() => packetbatch_encode([["a"], ["b"]], [$e, $e], 6, 0),
	fn() => packetbatch_encode(["a"], [], 6, 0),
	fn() => packetbatch_encode([[1]], [], 6, 0),
	fn() => packetbatch_encode([["a"]], [new stdClass], 6, 0),
	fn() => packetbatch_encode([["a"]], [], -1, 0),
	fn() => packetbatch_encode([["a"]], [], 99, 0),
	fn() => clone $e,
	fn() => serialize($e),
] as $f){
	try{
		$f();
		echo "No error\n";
	}catch(Throwable $error){
		echo get_class($error), ": ", $error->getMessage(), "\n";
	}
}
?>
--EXPECT--
string(12) "ff0161026263"
string(6) "ff0161"
array(0) {
}
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
ValueError: PacketBatchEncryptor::__construct(): Argument #1 ($key) must be exactly 32 bytes long
ValueError: PacketBatchEncryptor::__construct(): Argument #2 ($iv) must be exactly 16 bytes long
ValueError: An encryptor cannot be used by more than one batch
ValueError: Each batch must be an array of packet buffers
ValueError: Packet buffers must be strings
ValueError: Encryptors must be initialised PacketBatchEncryptor objects or null
ValueError: packetbatch_encode(): Argument #3 ($level) must be between 0 and 12
ValueError: packetbatch_encode(): Argument #3 ($level) must be between 0 and 12
Error: Trying to clone an uncloneable object of class PacketBatchEncryptor
Exception: Serialization of 'PacketBatchEncryptor' is not allowed
