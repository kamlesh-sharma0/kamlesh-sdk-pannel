<?php
declare(strict_types=1);
// Front controller: serve the KAMLESHMODZZ UI. Static files are served by Apache directly.
header('Content-Type: text/html; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
$ui = __DIR__ . '/ui.html';
if (!is_file($ui)) { http_response_code(500); echo 'UI missing'; exit; }
readfile($ui);
