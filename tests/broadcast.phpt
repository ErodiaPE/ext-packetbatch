--TEST--
Native broadcast preserves packet order, snapshots and subclass fallback
--EXTENSIONS--
packetbatch
--FILE--
<?php
namespace pocketmine\network\mcpe;
class NetworkSession{
	private array $sendBuffer = ["first"];
	function packets() : array{ return $this->sendBuffer; }
}
$a = new NetworkSession;
$b = new NetworkSession;
$custom = new class extends NetworkSession{};
$snapshot = $a->packets();
var_dump(packetbatch_broadcast([$a, $custom], ["ignored"]));
var_dump(packetbatch_broadcast([$a, $b], ["ignored", 42]));
var_dump(packetbatch_broadcast([5 => $a, 8 => $b, 9 => $a], ["", "b\0"]));
var_dump($snapshot === ["first"], $a->packets() === ["first", "", "b\0", "", "b\0"], $b->packets() === ["first", "", "b\0"]);
?>
--EXPECT--
bool(false)
bool(false)
bool(true)
bool(true)
bool(true)
bool(true)
