<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

// Ultra hardening: never leak stack traces / SQL to the client.
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $user = DB_USER;
        $pass = DB_PASS;
        $url = getenv('DATABASE_URL') ?: '';
        if ($url !== '') {
            $p = parse_url($url);
            if ($p !== false && !empty($p['host'])) {
                $dsn = 'pgsql:host=' . $p['host'] . ' port=' . ($p['port'] ?? 5432)
                    . ' dbname=' . ltrim((string) ($p['path'] ?? ''), '/');
                $user = rawurldecode((string) ($p['user'] ?? ''));
                $pass = rawurldecode((string) ($p['pass'] ?? ''));
                $opts = [];
                parse_str((string) ($p['query'] ?? ''), $opts);
                $sslmode = (string) ($opts['sslmode'] ?? 'require');
                $dsn .= " user={$user} password='" . str_replace(["\\", "'"], ["\\\\", "\\'"], $pass) . "' sslmode={$sslmode}";
            }
        }
        $pdo = new PDO($dsn, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        // Schema (including login_attempts, panel_files, signature tables)
        // is applied from schema.sql at deploy time.
    }
    return $pdo;
}

/** Translate the small set of MySQL-isms used by this package to PostgreSQL. */
function pg_sql(string $sql): string
{
    $sql = preg_replace('/DATE_ADD\(\s*COALESCE\(([^,]+),\s*NOW\(\)\)\s*,\s*INTERVAL\s+(\?|\d+)\s+DAY\s*\)/i', '(COALESCE($1, NOW()) + make_interval(days => $2::int))', $sql) ?? $sql;
    $sql = preg_replace('/DATE_ADD\(\s*NOW\(\)\s*,\s*INTERVAL\s+(\?|\d+)\s+DAY\s*\)/i', '(NOW() + make_interval(days => $1::int))', $sql) ?? $sql;
    $sql = preg_replace('/DATE_ADD\(\s*NOW\(\)\s*,\s*INTERVAL\s+(\?|\d+)\s+SECOND\s*\)/i', '(NOW() + make_interval(secs => $1::int))', $sql) ?? $sql;
    $sql = preg_replace('/DATE_SUB\(\s*NOW\(\)\s*,\s*INTERVAL\s+(\?|\d+)\s+DAY\s*\)/i', '(NOW() - make_interval(days => $1::int))', $sql) ?? $sql;
    $sql = preg_replace('/DATE_SUB\(\s*NOW\(\)\s*,\s*INTERVAL\s+(\?|\d+)\s+SECOND\s*\)/i', '(NOW() - make_interval(secs => $1::int))', $sql) ?? $sql;
    $sql = preg_replace('/ON DUPLICATE KEY UPDATE last_seen=NOW\(\),\s*package_name=VALUES\(package_name\)/i',
        'ON CONFLICT (user_key, device_id) DO UPDATE SET last_seen=NOW(), package_name=EXCLUDED.package_name', $sql) ?? $sql;
    $sql = str_ireplace('IFNULL(', 'COALESCE(', $sql);
    $sql = preg_replace('/`([^`]+)`/', '"$1"', $sql) ?? $sql;
    return $sql;
}

function out(mixed $data, int $code = 200): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');
    header('Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS');
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    header('Content-Security-Policy: default-src \'self\' \'unsafe-inline\' \'unsafe-eval\' data:; img-src \'self\' data:; connect-src \'self\'; frame-ancestors \'none\'; base-uri \'self\'; form-action \'self\'');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function fail(string $msg, int $code = 400): never { out(['error' => $msg], $code); }

function body(): array {
    static $cached = null;
    if ($cached !== null) return $cached;
    $raw = file_get_contents('php://input');
    if ($raw === false || $raw === '') return $cached = [];
    if (str_starts_with($raw, '[')) return $cached = ['items' => json_decode($raw, true) ?: []];
    $d = json_decode($raw, true);
    if (is_array($d)) return $cached = $d;
    return $cached = (is_array($_POST) ? $_POST : []);
}

function s(mixed $v): string { return is_scalar($v) ? (string)$v : ''; }
function i(mixed $v, int $def = 0): int { return (int)(is_numeric($v) ? $v : $def); }
function b(mixed $v): int { return ($v === true || $v === 1 || $v === '1' || $v === 'true') ? 1 : 0; }

function token(): string {
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (preg_match('/Bearer\s+(\S+)/i', $h, $m)) return $m[1];
    return s($_GET['token'] ?? '');
}

function require_auth(string $kind = 'admin'): array {
    $t = token();
    if ($t === '') fail('Unauthorized', 401);
    if ($kind === 'admin') {
        $row = db()->prepare('SELECT a.id, a.username FROM admin_sessions x JOIN admins a ON a.id=x.admin_id WHERE x.token=? AND x.expires_at>NOW() LIMIT 1');
    } else {
        $row = db()->prepare('SELECT c.id, c.username FROM client_sessions x JOIN client_accounts c ON c.id=x.client_id WHERE x.token=? AND x.expires_at>NOW() LIMIT 1');
    }
    $row->execute([$t]);
    $u = $row->fetch();
    if (!$u) fail('Unauthorized', 401);
    return $u;
}

function new_token(string $kind, int $id): string {
    $t = bin2hex(random_bytes(32));
    $table = $kind === 'admin' ? 'admin_sessions' : 'client_sessions';
    $col = $kind === 'admin' ? 'admin_id' : 'client_id';
    q("INSERT INTO $table (token, $col, expires_at) VALUES (?,?,DATE_ADD(NOW(), INTERVAL " . TOKEN_TTL . " SECOND))", [$t, $id]);
    return $t;
}

function q(string $sql, array $args = []): PDOStatement {
    $p = db()->prepare(pg_sql($sql));
    $p->execute($args);
    return $p;
}

function one(string $sql, array $args = []): ?array {
    $r = q($sql, $args)->fetch();
    return $r ?: null;
}

function all(string $sql, array $args = []): array { return q($sql, $args)->fetchAll(); }

function exec_sql(string $sql, array $args = []): int { return q($sql, $args)->rowCount(); }

/* ---- security schema (idempotent, auto-applies on the live DB) ---- */
function px_col(string $table, string $col, string $def): void {
    static $seen = [];
    $k = $table . '.' . $col;
    if (isset($seen[$k])) return;
    try {
        $r = one("SELECT COUNT(*) c FROM information_schema.columns WHERE table_schema='public' AND table_name=? AND column_name=?", [$table, $col]);
        if ((int)($r['c'] ?? 0) === 0) {
            $pgDef = str_ireplace(['TINYINT', 'INT AUTO_INCREMENT'], ['SMALLINT', 'SERIAL'], $def);
            exec_sql("ALTER TABLE $table ADD COLUMN $col $pgDef");
        }
    } catch (PDOException $e) { /* locked-down account: schema.sql still covers fresh installs */ }
    $seen[$k] = 1;
}

function px_security_schema(): void {
    $marker = __DIR__ . '/.px_security_schema_v4';
    if (is_file($marker)) return;
    px_col('license_keys', 'signature_mode', "VARCHAR(16) DEFAULT 'auto'");
    px_col('license_keys', 'signature_sha256', "TEXT DEFAULT ''");
    px_col('license_keys', 'signature_bound_at', 'DATETIME DEFAULT NULL');
    px_col('license_keys', 'signature_last_seen', "VARCHAR(128) DEFAULT ''");
    px_col('panel_settings', 'signature_mode', "VARCHAR(16) DEFAULT 'auto'");
    px_col('panel_settings', 'signature_sha256', "TEXT DEFAULT ''");
    try {
        exec_sql('CREATE TABLE IF NOT EXISTS signature_attestations ('
            . 'id INT AUTO_INCREMENT PRIMARY KEY, user_key VARCHAR(64) DEFAULT \'\', '
            . 'device_id VARCHAR(256) DEFAULT \'\', package_name VARCHAR(192) DEFAULT \'\', '
            . 'signature_sha256 VARCHAR(128) DEFAULT \'\', verdict VARCHAR(32) NOT NULL, '
            . 'detail TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, '
            . 'KEY idx_sig_dev (device_id, id))');
    } catch (PDOException $e) {}
    try {
        exec_sql('CREATE TABLE IF NOT EXISTS sdk_connect_nonces ('
            . 'id INT AUTO_INCREMENT PRIMARY KEY, nonce VARCHAR(128) NOT NULL, '
            . 'device_id VARCHAR(256) DEFAULT \'\', user_key VARCHAR(64) DEFAULT \'\', '
            . 'created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, '
            . 'KEY idx_nonce (nonce), KEY idx_created (created_at))');
        exec_sql('DELETE FROM sdk_connect_nonces WHERE created_at < DATE_SUB(NOW(), INTERVAL 1 DAY)');
    } catch (PDOException $e) {}
    @file_put_contents($marker, date('c'));
}

function settings(): array {
    $s = one('SELECT * FROM panel_settings WHERE id=1');
    if (!$s) return [];
    return $s;
}

function setting(string $key, mixed $def = null): mixed {
    $s = settings();
    return $s[$key] ?? $def;
}

function save_settings(array $patch): void {
    $allowed = ['app_name','version','maintenance','maintenance_msg','plugin_url','anogs_target_package',
        'anogs_ret_offsets','license_keys_enabled','free_access_enabled','free_access_duration',
        'free_access_max_loaders','emergency_safe_mode','emergency_safe_msg','broadcast_notice',
        'broadcast_notice_id','telegram_bot_token','telegram_chat_id','telegram_alerts_enabled',
        'signature_mode','signature_sha256'];
    $sets = []; $args = [];
    foreach ($patch as $k => $v) {
        if (!in_array($k, $allowed, true)) continue;
        if (is_bool($v)) $v = $v ? 1 : 0;
        if ($k === 'broadcast_notice_id' || str_ends_with($k, '_duration') || str_ends_with($k, '_loaders')) $v = i($v);
        $sets[] = "$k=?"; $args[] = is_scalar($v) ? (string)$v : '';
    }
    if (!$sets) return;
    $args[] = 1;
    exec_sql('UPDATE panel_settings SET ' . implode(',', $sets) . ', updated_at=NOW() WHERE id=1', $args);
}

function log_event(string $action, string $detail = ''): void {
    exec_sql('INSERT INTO activity_logs (action, detail) VALUES (?,?)', [substr($action, 0, 120), substr($detail, 0, 500)]);
}

function random_key(string $tag = 'FB', int $len = 14): string {
    $alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    do {
        $r = '';
        for ($n = 0; $n < $len; $n++) $r .= $alpha[random_int(0, strlen($alpha) - 1)];
        $key = strtoupper($tag) . '-' . $r;
    } while (one('SELECT id FROM license_keys WHERE user_key=?', [$key]));
    return $key;
}

function json_arr(mixed $v): array {
    if (is_array($v)) return $v;
    $d = json_decode(s($v), true);
    return is_array($d) ? $d : [];
}

function key_row(array $k): array {
    $k['id'] = i($k['id']);
    $k['max_loaders'] = i($k['max_loaders']);
    $k['duration_days'] = i($k['duration_days']);
    $k['unique_devices'] = i($k['unique_devices']);
    unset($k['lock_on_signature_mismatch'], $k['encrypt_on_lock'], $k['device_lock_enabled']);
    return $k;
}

function client_ip_hash(): string {
    // Cloudflare sets REMOTE_ADDR to the real visitor IP. Never trust a
    // client-supplied X-Forwarded-For: it would bypass the rate limiter.
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    return hash('sha256', $ip . '|' . ($_SERVER['HTTP_USER_AGENT'] ?? ''));
}

function rate_limited(string $bucket, int $limit, int $windowSeconds): bool {
    $count = (int)one('SELECT COUNT(*) c FROM login_attempts WHERE bucket=? AND created_at>DATE_SUB(NOW(), INTERVAL ? SECOND)', [$bucket, $windowSeconds])['c'];
    return $count >= $limit;
}

function note_login_failure(string $bucket): void {
    exec_sql('INSERT INTO login_attempts (bucket, ip_hash) VALUES (?,?)', [$bucket, client_ip_hash()]);
    exec_sql('DELETE FROM login_attempts WHERE created_at < DATE_SUB(NOW(), INTERVAL 1 DAY)');
}

function clear_login_failures(string $bucket): void {
    exec_sql('DELETE FROM login_attempts WHERE bucket=?', [$bucket]);
}

function telegram(string $text): void {
    if (!b(setting('telegram_alerts_enabled', 0))) return;
    $t = s(setting('telegram_bot_token')); $c = s(setting('telegram_chat_id'));
    if ($t === '' || $c === '') return;
    $url = 'https://api.telegram.org/bot' . rawurlencode($t) . '/sendMessage';
    $data = ['chat_id' => $c, 'text' => mb_substr($text, 0, 4000), 'parse_mode' => 'HTML'];
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($data), CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8]);
    curl_exec($ch); curl_close($ch);
}
