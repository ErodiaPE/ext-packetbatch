--TEST--
packetbatch_encode() reuses compression pools across repeated batches
--EXTENSIONS--
packetbatch
zlib
--FILE--
<?php
function poolFrame(array $packets) : string{
	$result = "";
	foreach($packets as $packet){
		for($n = strlen($packet); $n > 127; $n >>= 7){
			$result .= chr(($n & 127) | 128);
		}
		$result .= chr($n) . $packet;
	}
	return $result;
}

$levels = [1, 6, 12];
$thresholds = [null, 256];
$shared = str_repeat("shared-packet-", 24);
$batches = [];
for($i = 0; $i < 12; ++$i){
	// Each call has multiple batches with repeated input to exercise the shared pool.
	$packets = ["batch-$i", $shared, str_repeat(chr(65 + $i), 48 + $i)];
	$batches["batch-$i"] = $packets;
}

for($cycle = 0; $cycle < 80; ++$cycle){
	// Alternate small batches with distinct payloads whose aggregate is over 200 KiB.
	$large = ($cycle % 2) === 1;
	$cycleBatches = [];
	$expected = [];
	$batchCount = $large ? 5 : count($batches);
	for($i = 0; $i < $batchCount; ++$i){
		$id = "cycle-$cycle-batch-$i";
		if($large){
			$packets = ["$id", str_repeat(chr(33 + (($cycle + $i) % 80)), 42_000 + $i * 137), $shared];
		}else{
			$packets = $batches["batch-$i"];
		}
		$cycleBatches[$id] = $packets;
		$expected[$id] = poolFrame($packets);
	}
	if($large){
		$total = array_sum(array_map(static fn(array $packets) : int => array_sum(array_map('strlen', $packets)), $cycleBatches));
		if($total <= 200 * 1024) echo "Large cycle below 200 KiB\n";
	}

	$cycleBatches["copy"] = $cycleBatches[$id];
	$expected["copy"] = $expected[$id];
	$level = $levels[$cycle % count($levels)];
	$threshold = $thresholds[intdiv($cycle, count($levels)) % count($thresholds)];
	$payloads = packetbatch_encode($cycleBatches, [], $level, $threshold);
	if(array_keys($payloads) !== array_keys($expected)) echo "Wrong batch order at cycle $cycle\n";
	foreach($payloads as $id => $payload){
		if($payload[0] !== ($threshold === null ? "\xff" : "\x00")) echo "Wrong prefix\n";
		$plain = $threshold === null ? substr($payload, 1) : gzinflate(substr($payload, 1));
		if($plain !== $expected[$id]) echo "Wrong packet data at cycle $cycle for $id\n";
	}
}
echo "done\n";
?>
--EXPECT--
done
