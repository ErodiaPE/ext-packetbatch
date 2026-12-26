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
$offsets = [];
for($tick = 0; $tick < 10; ++$tick){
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

$e = new PacketBatchEncryptor(str_repeat("k", 32), str_repeat("i", 16));
foreach([
	fn() => new PacketBatchEncryptor("short", str_repeat("i", 16)),
	fn() => packetbatch_encode([["a"], ["b"]], [$e, $e], 6, 0),
	fn() => packetbatch_encode(["a"], [], 6, 0),
	fn() => packetbatch_encode([[1]], [], 6, 0),
	fn() => packetbatch_encode([["a"]], [new stdClass], 6, 0),
	fn() => packetbatch_encode([["a"]], [], 99, 0),
	fn() => clone $e
] as $f){
	try{
		$f();
		echo "No error\n";
	}catch(Error $error){
		echo get_class($error), ": ", $error->getMessage(), "\n";
	}
}
?>
--EXPECT--
string(12) "ff0161026263"
string(6) "ff0161"
array(0) {
}
ValueError: PacketBatchEncryptor::__construct(): Argument #1 ($key) must be exactly 32 bytes long
ValueError: An encryptor cannot be used by more than one batch
ValueError: Each batch must be an array of packet buffers
ValueError: Packet buffers must be strings
ValueError: Encryptors must be initialised PacketBatchEncryptor objects or null
ValueError: packetbatch_encode(): Argument #3 ($level) must be between 0 and 12
Error: Trying to clone an uncloneable object of class PacketBatchEncryptor
