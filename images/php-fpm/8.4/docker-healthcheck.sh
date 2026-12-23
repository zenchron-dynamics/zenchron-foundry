#!/bin/sh
# Zenchron Dynamics — PHP-FPM healthcheck.
# Sends a FastCGI request for ping.path (www.conf) and requires the "pong" reply,
# which only a free worker can give. A TCP connect is not enough: the kernel's
# listen backlog accepts connections while every worker is stuck.
# Exit 0 = healthy. Used by the image HEALTHCHECK instruction.
exec php -r '
$s = @fsockopen("127.0.0.1", 9000, $e, $m, 1);
if (!$s) { exit(1); }
stream_set_timeout($s, 1);
$p = "";
foreach (["SCRIPT_NAME" => "/-/fpm-ping", "SCRIPT_FILENAME" => "/-/fpm-ping", "REQUEST_METHOD" => "GET"] as $k => $v) {
    $p .= chr(strlen($k)) . chr(strlen($v)) . $k . $v;
}
// FastCGI records: BEGIN_REQUEST (responder), PARAMS, empty PARAMS, empty STDIN.
fwrite($s, pack("CCnnCx", 1, 1, 1, 8, 0) . pack("nCx5", 1, 0)
    . pack("CCnnCx", 1, 4, 1, strlen($p), 0) . $p
    . pack("CCnnCx", 1, 4, 1, 0, 0) . pack("CCnnCx", 1, 5, 1, 0, 0));
exit(str_contains((string) stream_get_contents($s), "pong") ? 0 : 1);
'
