<?php
declare(strict_types=1);
$url = getenv('DATABASE_URL') ?: '';
$p = parse_url($url);
$host = $p['host'] ?? 'localhost';
$port = (int) ($p['port'] ?? 5432);
$db   = ltrim((string) ($p['path'] ?? ''), '/') ?: 'postgres';
$user = rawurldecode((string) ($p['user'] ?? ''));
$pass = rawurldecode((string) ($p['pass'] ?? ''));
$adminUser = getenv('ADMIN_USER') ?: 'admin';
$adminPass = getenv('ADMIN_PASSWORD') ?: 'admin123';
$e = fn(string $s): string => str_replace(["'", '\\'], ["\\'", '\\\\'], $s);
$cfg = "<?php\ndeclare(strict_types=1);\n"
    . "const DB_HOST = '" . $e($host) . "';\n"
    . "const DB_NAME = '" . $e($db) . "';\n"
    . "const DB_USER = '" . $e($user) . "';\n"
    . "const DB_PASS = '" . $e($pass) . "';\n"
    . "const APP_NAME = 'Parallax Box';\n"
    . "const APP_VERSION = '1.0.0';\n"
    . "const ADMIN_USER = '" . $e($adminUser) . "';\n"
    . "const ADMIN_PASSWORD = '" . $e($adminPass) . "';\n"
    . "const TOKEN_TTL = 604800;\n"
    . "const UPLOAD_DIR = __DIR__ . '/../private/uploads';\n";
file_put_contents('/var/www/html/config.php', $cfg);
