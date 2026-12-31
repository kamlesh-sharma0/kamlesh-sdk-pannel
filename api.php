<?php
declare(strict_types=1);
require_once __DIR__ . '/lib.php';
require_once __DIR__ . '/security.php';
px_security_schema();

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$path = trim(preg_replace('#^/api/?#', '', $uri) ?? '', '/');
$d = body();

if ($method === 'OPTIONS') out([]);

function keys_all(): array {
    return array_map('key_row', all('SELECT * FROM license_keys ORDER BY id DESC'));
}
function stats_all(): array {
    return [
        'totalKeys' => (int)one('SELECT COUNT(*) c FROM license_keys')['c'],
        'activeKeys' => (int)one("SELECT COUNT(*) c FROM license_keys WHERE status='active'")['c'],
        'totalDevices' => (int)one('SELECT COUNT(*) c FROM sdk_devices')['c'],
        'totalClients' => (int)one('SELECT COUNT(*) c FROM client_accounts')['c'],
        'totalCrashes' => (int)one('SELECT COUNT(*) c FROM crash_reports')['c'],
    ];
}
function key_or_fail(int $id): array {
    $k = one('SELECT * FROM license_keys WHERE id=?', [$id]);
    if (!$k) fail('Key not found', 404);
    return key_row($k);
}
function apply_key_input(array $in, array $old = []): array {
    $tag = strtoupper(s($in['product_tag'] ?? $old['product_tag'] ?? 'FB'));
    if (!in_array($tag, ['FB', 'MUNDO'], true)) $tag = 'FB';
    $loaders = max(0, i($in['max_loaders'] ?? $old['max_loaders'] ?? 1));
    $dur = max(1, i($in['duration_days'] ?? $old['duration_days'] ?? 30));
    $packages = $in['bound_packages'] ?? ($old['bound_packages'] ?? []);
    if (!is_array($packages)) $packages = array_values(array_filter(array_map('trim', explode(',', s($packages)))));
    $packages = array_values(array_unique(array_filter(array_map('strval', $packages))));
    $lock = b($in['package_lock'] ?? ($old['package_lock'] ?? 0));
    if (!$lock && !isset($in['bound_packages'])) $packages = json_arr($old['bound_packages'] ?? '[]');
    $configs = $in['package_configs'] ?? ($old['package_configs'] ?? []);
    if (!is_array($configs)) $configs = [];
    return [
        'user_key' => s($in['user_key'] ?? $old['user_key'] ?? ''),
        'product_tag' => $tag,
        'max_loaders' => $loaders,
        'duration_days' => $dur,
        'bound_packages' => json_encode($lock ? $packages : $packages, JSON_UNESCAPED_UNICODE),
        'package_configs' => json_encode($configs, JSON_UNESCAPED_UNICODE),
        'note' => substr(s($in['note'] ?? $old['note'] ?? ''), 0, 250),
        'plugin_url' => s($in['plugin_url'] ?? $old['plugin_url'] ?? ''),
        'update_apk_url' => s($in['update_apk_url'] ?? $old['update_apk_url'] ?? ''),
        'update_version' => s($in['update_version'] ?? $old['update_version'] ?? '1.0.0'),
        'update_changelog' => s($in['update_changelog'] ?? $old['update_changelog'] ?? ''),
        'account_type' => s($in['account_type'] ?? $old['account_type'] ?? 'own'),
        'client_username' => s($in['client_username'] ?? $old['client_username'] ?? '') ?: null,
        'status' => s($in['status'] ?? $old['status'] ?? 'active'),
    ];
}

/* ---------------- health ---------------- */
if ($path === 'health') out(['ok' => true, 'service' => 'KAMLESHMODZZ Panel', 'version' => APP_VERSION, 'time' => date('c')]);

/* ---------------- admin login ---------------- */
if ($path === 'admin/login' && $method === 'POST') {
    $u = substr(s($d['username'] ?? ''), 0, 64);
    $p = s($d['password'] ?? '');
    $bucket = 'admin:' . client_ip_hash();
    if (rate_limited($bucket, 8, 900)) fail('Too many login attempts. Try again later.', 429);
    $a = one('SELECT * FROM admins WHERE username=?', [$u]);
    $ok = $a && password_verify($p, $a['password_hash']);
    if (!$ok && $u === ADMIN_USER && $p === ADMIN_PASSWORD) {
        $a = one('SELECT * FROM admins WHERE username=?', [$u]);
        $ok = (bool)$a;
    }
    if (!$ok) {
        note_login_failure($bucket);
        log_event('admin.login_failed', $u);
        fail('Invalid username or password', 401);
    }
    clear_login_failures($bucket);
    log_event('admin.login', $u);
    $p = str_repeat("\0", strlen($p));
    out(['token' => new_token('admin', i($a['id'])), 'username' => $a['username'], 'role' => 'admin']);
}
if ($path === 'admin/security' && $method === 'GET') {
    require_auth();
    out(['password_hashing' => 'bcrypt', 'tokens' => 'random-256bit', 'token_ttl_seconds' => TOKEN_TTL,
         'login_rate_limit' => '8 per 15 min per IP', 'headers_hardened' => true,
         'panel_endpoint_auth' => 'HMAC-SHA256', 'sdk_session' => 'ChaCha20-encrypted + integrity tag']);
}

/* ---------------- client login ---------------- */
if ($path === 'auth/login' && $method === 'POST') {
    $u = substr(s($d['username'] ?? ''), 0, 64); $p = s($d['password'] ?? '');
    $bucket = 'client:' . client_ip_hash();
    if (rate_limited($bucket, 12, 900)) fail('Too many login attempts. Try again later.', 429);
    $c = one('SELECT * FROM client_accounts WHERE username=?', [$u]);
    if ($c && password_verify($p, $c['password_hash'])) {
        if ($c['status'] !== 'active') out(['error' => 'Account suspended'], 403);
        clear_login_failures($bucket);
        out(['token' => new_token('client', i($c['id'])), 'username' => $c['username'], 'role' => $c['role'], 'user_key' => $c['user_key']]);
    }
    $key = strtoupper(s($d['key'] ?? $u));
    if ($key !== '') {
        $k = one('SELECT * FROM license_keys WHERE user_key=?', [$key]);
        if ($k && $k['status'] === 'active' && b(setting('license_keys_enabled', 1))) {
            clear_login_failures($bucket);
            out(['token' => new_token('client', 0), 'username' => $key, 'role' => 'client', 'user_key' => $key]);
        }
    }
    note_login_failure($bucket);
    out(['error' => 'Invalid credentials'], 401);
}

/* ---------------- admin bootstrap / stats ---------------- */
if ($path === 'admin/bootstrap') {
    require_auth();
    out(['stats' => stats_all(), 'keys' => keys_all(), 'settings' => settings()]);
}
if ($path === 'admin/stats') { require_auth(); out(stats_all()); }
if ($path === 'admin/keys' && $method === 'GET') { require_auth(); out(['keys' => keys_all()]); }

/* ---------------- key create ---------------- */
if ($path === 'admin/keys/create' && $method === 'POST') {
    require_auth();
    $count = min(20, max(1, i($d['count'] ?? 1)));
    $tag = strtoupper(s($d['product_tag'] ?? 'FB'));
    $created = [];
    for ($n = 0; $n < $count; $n++) {
        $custom = $n === 0 ? strtoupper(trim(s($d['custom_key'] ?? ''))) : '';
        $key = $custom !== '' ? $custom : random_key($tag);
        if (one('SELECT id FROM license_keys WHERE user_key=?', [$key])) continue;
        $f = apply_key_input($d);
        $f['user_key'] = $key;
        $exp = date('Y-m-d H:i:s', time() + $f['duration_days'] * 86400);
        $sigMode = strtolower(s($d['signature_mode'] ?? 'auto'));
        if (!in_array($sigMode, ['any', 'auto', 'custom'], true)) $sigMode = 'auto';
        exec_sql('INSERT INTO license_keys (user_key, product_tag, duration_days, status, note, max_loaders, bound_packages, package_configs, expires_at, account_type, client_username, plugin_url, update_apk_url, update_version, update_changelog, signature_mode, signature_sha256) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [
            $f['user_key'], $f['product_tag'], $f['duration_days'], $f['status'], $f['note'], $f['max_loaders'],
            $f['bound_packages'], $f['package_configs'], $exp, $f['account_type'], $f['client_username'],
            $f['plugin_url'], $f['update_apk_url'], $f['update_version'], $f['update_changelog'],
            $sigMode, implode(',', px_sig_list($d['signature_sha256'] ?? '')),
        ]);
        $created[] = $key;
    }
    log_event('keys.create', implode(',', $created));
    out(['keys' => $created, 'count' => count($created)]);
}

/* ---------------- key edit / delete / toggle ---------------- */
if (preg_match('#^admin/keys/(\d+)/edit$#', $path, $m) && $method === 'POST') {
    require_auth();
    $old = key_or_fail((int)$m[1]);
    $f = apply_key_input($d, $old);
    exec_sql('UPDATE license_keys SET user_key=?,product_tag=?,duration_days=?,status=?,note=?,max_loaders=?,bound_packages=?,package_configs=?,plugin_url=?,update_apk_url=?,update_version=?,update_changelog=?,account_type=?,client_username=? WHERE id=?', [
        $f['user_key'], $f['product_tag'], $f['duration_days'], $f['status'], $f['note'], $f['max_loaders'],
        $f['bound_packages'], $f['package_configs'], $f['plugin_url'], $f['update_apk_url'], $f['update_version'],
        $f['update_changelog'], $f['account_type'], $f['client_username'], $old['id'],
    ]);
    log_event('key.edit', $f['user_key']);
    out(['ok' => true, 'key' => $f]);
}
if (preg_match('#^admin/keys/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth();
    $k = key_or_fail((int)$m[1]);
    exec_sql('DELETE FROM license_keys WHERE id=?', [$k['id']]);
    exec_sql('DELETE FROM sdk_devices WHERE user_key=?', [$k['user_key']]);
    log_event('key.delete', $k['user_key']);
    out(['ok' => true]);
}
if ($path === 'admin/keys/toggle-ban' && $method === 'POST') {
    require_auth();
    $k = key_or_fail(i($d['id']));
    $status = $k['status'] === 'active' ? 'banned' : 'active';
    exec_sql('UPDATE license_keys SET status=? WHERE id=?', [$status, $k['id']]);
    out(['ok' => true, 'status' => $status]);
}
if ($path === 'admin/keys/extend' && $method === 'POST') {
    require_auth();
    $k = key_or_fail(i($d['id']));
    $days = i($d['days'], 30);
    exec_sql('UPDATE license_keys SET duration_days=duration_days+?, expires_at=DATE_ADD(COALESCE(expires_at,NOW()), INTERVAL ? DAY), status=\'active\' WHERE id=?', [$days, $days, $k['id']]);
    out(['ok' => true]);
}
if ($path === 'admin/keys/reset-device' && $method === 'POST') {
    require_auth();
    $k = key_or_fail(i($d['id']));
    exec_sql('UPDATE license_keys SET device_id=NULL, first_used_at=NULL WHERE id=?', [$k['id']]);
    exec_sql('DELETE FROM sdk_devices WHERE user_key=?', [$k['user_key']]);
    out(['ok' => true]);
}
if ($path === 'admin/keys/reset-packages' && $method === 'POST') {
    require_auth();
    $k = key_or_fail(i($d['id']));
    exec_sql('UPDATE license_keys SET bound_packages=\'[]\', package_configs=\'[]\' WHERE id=?', [$k['id']]);
    out(['ok' => true]);
}

/* ---------------- clients ---------------- */
if ($path === 'admin/clients' && $method === 'GET') { require_auth(); out(['clients' => all('SELECT * FROM client_accounts ORDER BY id DESC')]); }
if (preg_match('#^admin/clients/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth(); exec_sql('DELETE FROM client_accounts WHERE id=?', [(int)$m[1]]); out(['ok' => true]);
}
if (preg_match('#^admin/clients/(\d+)/toggle-status$#', $path, $m) && $method === 'POST') {
    require_auth();
    $c = one('SELECT * FROM client_accounts WHERE id=?', [(int)$m[1]]);
    if (!$c) fail('Client not found', 404);
    $st = $c['status'] === 'active' ? 'banned' : 'active';
    exec_sql('UPDATE client_accounts SET status=? WHERE id=?', [$st, $c['id']]);
    out(['ok' => true, 'status' => $st]);
}
if (preg_match('#^admin/clients/(\d+)/regenerate-key$#', $path, $m) && $method === 'POST') {
    require_auth();
    $c = one('SELECT * FROM client_accounts WHERE id=?', [(int)$m[1]]);
    if (!$c) fail('Client not found', 404);
    $key = random_key('FB');
    exec_sql('UPDATE client_accounts SET user_key=? WHERE id=?', [$key, $c['id']]);
    exec_sql('INSERT INTO license_keys (user_key, status, client_username) VALUES (?,?,?)', [$key, 'active', $c['username']]);
    out(['ok' => true, 'user_key' => $key]);
}
if (preg_match('#^admin/clients/(\d+)/edit$#', $path, $m) && $method === 'POST') {
    require_auth();
    exec_sql('UPDATE client_accounts SET username=?, role=?, status=?, note=?, duration_days=? WHERE id=?', [
        s($d['username'] ?? ''), s($d['role'] ?? 'buyer'), s($d['status'] ?? 'active'), s($d['note'] ?? ''), i($d['duration_days'], 30), (int)$m[1],
    ]);
    out(['ok' => true]);
}
if (preg_match('#^admin/clients/(\d+)/packages$#', $path, $m)) {
    require_auth();
    $c = one('SELECT * FROM client_accounts WHERE id=?', [(int)$m[1]]);
    if (!$c) fail('Client not found', 404);
    if ($method === 'GET') out(['packages' => json_arr($c['note'])]);
    exec_sql('UPDATE client_accounts SET note=? WHERE id=?', [json_encode($d['packages'] ?? [], JSON_UNESCAPED_UNICODE), $c['id']]);
    out(['ok' => true]);
}

/* ---------------- crashes ---------------- */
if ($path === 'admin/crashes' && $method === 'GET') {
    require_auth();
    out(['crashes' => all('SELECT * FROM crash_reports ORDER BY id DESC LIMIT 500')]);
}
if (preg_match('#^admin/crashes/(\d+)$#', $path, $m) && $method === 'GET') {
    require_auth();
    $r = one('SELECT * FROM crash_reports WHERE id=?', [(int)$m[1]]);
    if (!$r) fail('Report not found', 404);
    out($r);
}
if (preg_match('#^admin/crashes/(\d+)/download$#', $path, $m) && $method === 'GET') {
    require_auth();
    $r = one('SELECT * FROM crash_reports WHERE id=?', [(int)$m[1]]);
    if (!$r) fail('Report not found', 404);
    header('Content-Type: text/plain; charset=utf-8');
    header('Content-Disposition: attachment; filename="crash-' . $r['id'] . '.txt"');
    echo $r['stacktrace']; exit;
}
if ($path === 'admin/crashes/clear' && $method === 'DELETE') { require_auth(); exec_sql('TRUNCATE TABLE crash_reports'); out(['ok' => true]); }

/* ---------------- settings ---------------- */
if ($path === 'admin/settings' && $method === 'GET') { require_auth(); out(settings()); }
if ($path === 'admin/settings' && $method === 'POST') {
    require_auth(); save_settings($d); log_event('settings.save'); out(['ok' => true] + settings());
}
if ($path === 'admin/toggle-free-access' && $method === 'POST') {
    require_auth(); $v = b(setting('free_access_enabled', 0)) ? 0 : 1; save_settings(['free_access_enabled' => $v]); out(['ok' => true, 'enabled' => $v]);
}
if ($path === 'admin/toggle-safe-mode' && $method === 'POST') {
    require_auth(); $v = b(setting('emergency_safe_mode', 0)) ? 0 : 1; save_settings(['emergency_safe_mode' => $v]); out(['ok' => true, 'enabled' => $v]);
}
if ($path === 'admin/broadcast-notice' && $method === 'POST') {
    require_auth(); save_settings(['broadcast_notice' => s($d['notice'] ?? ''), 'broadcast_notice_id' => i($d['id'] ?? 0)]); out(['ok' => true]);
}
if ($path === 'admin/telegram-test' && $method === 'POST') {
    require_auth(); telegram('🟢 <b>KAMLESHMODZZ Panel</b> Telegram alert test OK.'); out(['ok' => true]);
}

/* ---------------- game offsets ---------------- */
if ($path === 'admin/game-offsets' && $method === 'GET') { require_auth(); out(['offsets' => all('SELECT * FROM game_offsets ORDER BY id DESC')]); }
if ($path === 'admin/game-offsets' && $method === 'POST') {
    require_auth();
    $pkg = trim(s($d['game_pkg'] ?? ''));
    if ($pkg === '') fail('Game package required');
    exec_sql('INSERT INTO game_offsets (game_pkg, version_tag, build_id, offsets, enabled) VALUES (?,?,?,?,1)', [
        $pkg, s($d['version_tag'] ?? 'default') ?: 'default', s($d['build_id'] ?? ''), s($d['offsets'] ?? ''),
    ]);
    out(['ok' => true]);
}
if ($path === 'admin/game-offsets/toggle' && $method === 'POST') {
    require_auth(); exec_sql('UPDATE game_offsets SET enabled=? WHERE id=?', [b($d['enabled']), i($d['id'])]); out(['ok' => true]);
}
if (preg_match('#^admin/game-offsets/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth(); exec_sql('DELETE FROM game_offsets WHERE id=?', [(int)$m[1]]); out(['ok' => true]);
}

/* ---------------- blacklist / referrals / logs ---------------- */
if ($path === 'admin/blacklist' && $method === 'GET') { require_auth(); out(['blacklist' => all('SELECT * FROM hwid_blacklist ORDER BY id DESC')]); }
if ($path === 'admin/blacklist/add' && $method === 'POST') {
    require_auth();
    exec_sql('INSERT IGNORE INTO hwid_blacklist (device_id, reason) VALUES (?,?)', [s($d['device_id'] ?? ''), s($d['reason'] ?? 'Unauthorized activity') ?: 'Unauthorized activity']);
    out(['ok' => true]);
}
if (preg_match('#^admin/blacklist/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth(); exec_sql('DELETE FROM hwid_blacklist WHERE id=?', [(int)$m[1]]); out(['ok' => true]);
}
if ($path === 'admin/referrals/list' && $method === 'GET') { require_auth(); out(['referrals' => all('SELECT * FROM referral_codes ORDER BY id DESC')]); }
if ($path === 'admin/referrals/create' && $method === 'POST') {
    require_auth();
    $code = strtoupper(trim(s($d['code'] ?? ''))) ?: strtoupper(bin2hex(random_bytes(4)));
    if (one('SELECT id FROM referral_codes WHERE code=?', [$code])) fail('Code already exists', 409);
    exec_sql('INSERT INTO referral_codes (code,duration_days,usage_limit,note) VALUES (?,?,?,?)', [$code, i($d['duration_days'], 30), i($d['usage_limit'], 1), s($d['note'] ?? '')]);
    out(['ok' => true, 'code' => $code]);
}
if (preg_match('#^admin/referrals/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth(); exec_sql('DELETE FROM referral_codes WHERE id=?', [(int)$m[1]]); out(['ok' => true]);
}
if ($path === 'admin/logs' && $method === 'GET') { require_auth(); out(['logs' => all('SELECT * FROM activity_logs ORDER BY id DESC LIMIT 500')]); }
if ($path === 'admin/logs/clear' && $method === 'DELETE') { require_auth(); exec_sql('TRUNCATE TABLE activity_logs'); out(['ok' => true]); }
if ($path === 'admin/clean-production' && $method === 'POST') { require_auth(); out(['ok' => true, 'cleaned' => 0]); }

/* ---------------- uploads (B2-compatible local storage) ---------------- */
if ($path === 'admin/b2/upload' && $method === 'POST') {
    require_auth();
    $name = basename(s($d['name'] ?? 'file.bin'));
    $name = preg_replace('/[^A-Za-z0-9._-]/', '_', $name) ?: 'file.bin';
    if (!is_dir(UPLOAD_DIR)) @mkdir(UPLOAD_DIR, 0755, true);
    $raw = base64_decode(s($d['data'] ?? ''), true);
    if ($raw === false) fail('Invalid base64 data');
    if (strlen($raw) > 35 * 1024 * 1024) fail('File too large');
    $dest = UPLOAD_DIR . '/' . $name;
    if (file_put_contents($dest, $raw) === false) fail('Write failed', 500);
    exec_sql('INSERT INTO uploads (name,path,size) VALUES (?,?,?)', [$name, $dest, strlen($raw)]);
    out(['ok' => true, 'name' => $name, 'url' => '/api/public/b2-file?name=' . rawurlencode($name)]);
}
if ($path === 'public/b2-file') {
    $name = basename(s($_GET['name'] ?? ''));
    $file = UPLOAD_DIR . '/' . $name;
    if ($name === '' || !is_file($file)) fail('File not found', 404);
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    $types = ['apk' => 'application/vnd.android.package-archive', 'so' => 'application/octet-stream',
        'json' => 'application/json', 'txt' => 'text/plain', 'png' => 'image/png', 'zip' => 'application/zip'];
    header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
    header('Content-Length: ' . filesize($file));
    readfile($file); exit;
}

/* ---------------- public SDK endpoints ---------------- */
if ($path === 'public/update-check') {
    $key = strtoupper(trim(s($_GET['key'] ?? '')));
    $pkg = s($_GET['package'] ?? '');
    $version = s($_GET['version'] ?? '1.0.0');
    if (!b(setting('license_keys_enabled', 1))) fail('License system temporarily disabled', 403);
    if (b(setting('emergency_safe_mode', 0))) fail(s(setting('emergency_safe_msg')), 503);
    $k = one('SELECT * FROM license_keys WHERE user_key=?', [$key]);
    if (!$k || $k['status'] !== 'active') fail('Invalid or expired key', 403);
    $exp = $k['expires_at'];
    if ($exp && strtotime($exp) < time()) {
        exec_sql("UPDATE license_keys SET status='expired' WHERE id=?", [$k['id']]);
        fail('Key expired', 403);
    }
    $bound = json_arr($k['bound_packages']);
    if ($bound && $pkg !== '' && !in_array($pkg, $bound, true)) fail('Package not licensed', 403);
    $offsets = [];
    foreach (all('SELECT * FROM game_offsets WHERE enabled=1 AND (game_pkg=? OR game_pkg=\'any\') ORDER BY id DESC', [$pkg]) as $g) {
        $offsets[] = ['game_pkg' => $g['game_pkg'], 'version_tag' => $g['version_tag'], 'build_id' => $g['build_id'], 'offsets' => $g['offsets']];
    }
    out([
        'ok' => true, 'key' => $key, 'status' => 'active',
        'plugin_url' => s($k['plugin_url']) ?: s(setting('plugin_url')),
        'update_apk_url' => s($k['update_apk_url']),
        'update_version' => s($k['update_version']) ?: '1.0.0',
        'update_changelog' => s($k['update_changelog']),
        'notice' => s(setting('broadcast_notice')),
        'notice_id' => i(setting('broadcast_notice_id', 0)),
        'anogs_target_package' => s(setting('anogs_target_package')),
        'anogs_ret_offsets' => s(setting('anogs_ret_offsets')),
        'offsets' => $offsets,
        'max_loaders' => i($k['max_loaders']),
        'expires_at' => $k['expires_at'],
        'server_time' => date('c'),
    ]);
}
if ($path === 'public/free-access') {
    out(['enabled' => b(setting('free_access_enabled', 0)), 'duration' => i(setting('free_access_duration', 3)), 'max_loaders' => i(setting('free_access_max_loaders', 1))]);
}
if ($path === 'public/register-free-tester' && $method === 'POST') {
    if (!b(setting('free_access_enabled', 0))) fail('Free access is disabled', 403);
    $u = strtolower(preg_replace('/[^a-z0-9_]/', '', s($d['username'] ?? '')));
    $p = s($d['password'] ?? '');
    if ($u === '' || strlen($p) < 6) fail('Invalid username or password');
    if (one('SELECT id FROM client_accounts WHERE username=?', [$u])) fail('Username taken', 409);
    $days = i(setting('free_access_duration', 3));
    $key = random_key('FB');
    exec_sql('INSERT INTO client_accounts (username,password_hash,user_key,role,status,duration_days,expires_at) VALUES (?,?,?,\'buyer\',\'active\',?,DATE_ADD(NOW(),INTERVAL ? DAY))', [$u, password_hash($p, PASSWORD_DEFAULT), $key, $days, $days]);
    exec_sql('INSERT INTO license_keys (user_key,duration_days,account_type,client_username,expires_at) VALUES (?,?,\'free\',?,DATE_ADD(NOW(),INTERVAL ? DAY))', [$key, $days, $u, $days]);
    out(['ok' => true, 'user_key' => $key, 'username' => $u]);
}
if ($path === 'public/register-with-referral' && $method === 'POST') {
    $code = strtoupper(s($d['referral_code'] ?? ''));
    $r = one('SELECT * FROM referral_codes WHERE code=? AND status=\'active\'', [$code]);
    if (!$r || i($r['used_count']) >= i($r['usage_limit'])) fail('Invalid referral code', 403);
    $u = strtolower(preg_replace('/[^a-z0-9_]/', '', s($d['username'] ?? '')));
    $p = s($d['password'] ?? '');
    if ($u === '' || strlen($p) < 6) fail('Invalid username or password');
    if (one('SELECT id FROM client_accounts WHERE username=?', [$u])) fail('Username taken', 409);
    $days = i($r['duration_days'], 30);
    $key = random_key('FB');
    exec_sql('INSERT INTO client_accounts (username,password_hash,user_key,role,status,duration_days,expires_at,referral_code) VALUES (?,?,?,\'buyer\',\'active\',?,DATE_ADD(NOW(),INTERVAL ? DAY),?)', [$u, password_hash($p, PASSWORD_DEFAULT), $key, $days, $days, $code]);
    exec_sql('INSERT INTO license_keys (user_key,duration_days,account_type,client_username,expires_at) VALUES (?,?,\'referral\',?,DATE_ADD(NOW(),INTERVAL ? DAY))', [$key, $days, $u, $days]);
    exec_sql('UPDATE referral_codes SET used_count=used_count+1 WHERE id=?', [$r['id']]);
    out(['ok' => true, 'user_key' => $key]);
}
if ($path === 'telemetry/crash' && $method === 'POST') {
    exec_sql('INSERT INTO crash_reports (brand,model,android_version,sdk_int,app_version,crash_type,crash_category,so_name,fault_offset,user_key,client_username,stacktrace,device_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', [
        substr(s($d['brand'] ?? 'Unknown'), 0, 60), substr(s($d['model'] ?? 'Unknown'), 0, 120), substr(s($d['android_version'] ?? 'Unknown'), 0, 30),
        i($d['sdk_int'] ?? 0), substr(s($d['app_version'] ?? '1.0.0'), 0, 30), substr(s($d['crash_type'] ?? 'Unknown'), 0, 120),
        substr(s($d['crash_category'] ?? 'java'), 0, 30), s($d['so_name'] ?? null) ?: null, s($d['fault_offset'] ?? null) ?: null,
        s($d['user_key'] ?? null) ?: null, s($d['client_username'] ?? null) ?: null, s($d['stacktrace'] ?? ''), s($d['device_id'] ?? null) ?: null,
    ]);
    $id = (int)db()->lastInsertId();
    telegram('🔴 <b>KAMLESHMODZZ Crash #' . $id . '</b> — ' . htmlspecialchars(s($d['crash_type'] ?? 'Unknown')));
    out(['ok' => true, 'id' => $id]);
}
if ($path === 'telemetry/anogs-offsets' && $method === 'POST') {
    save_settings(['anogs_target_package' => s($d['game_pkg'] ?? s($d['package'] ?? '')), 'anogs_ret_offsets' => s($d['offsets'] ?? '')]);
    out(['ok' => true]);
}
if ($path === 'internal/device-status') {
    $did = s($_GET['device_id'] ?? s($d['device_id'] ?? ''));
    $ban = one('SELECT * FROM hwid_blacklist WHERE device_id=?', [$did]);
    $dev = one('SELECT * FROM sdk_devices WHERE device_id=? ORDER BY id DESC LIMIT 1', [$did]);
    out(['device_id' => $did, 'banned' => (bool)$ban, 'reason' => $ban['reason'] ?? null, 'last_seen' => $dev['last_seen'] ?? null, 'user_key' => $dev['user_key'] ?? null]);
}
if ($path === 'internal/device-ban' && $method === 'POST') {
    exec_sql('INSERT IGNORE INTO hwid_blacklist (device_id,reason) VALUES (?,?)', [s($d['device_id'] ?? ''), s($d['reason'] ?? 'Security violation') ?: 'Security violation']);
    out(['ok' => true]);
}

/* ---------------- client self-service ---------------- */
if ($path === 'client/me') {
    $c = require_auth('client');
    $row = one('SELECT * FROM client_accounts WHERE id=?', [$c['id']]);
    out(['id' => $c['id'], 'username' => $c['username'], 'user_key' => $row['user_key'] ?? null, 'status' => $row['status'] ?? 'active', 'expires_at' => $row['expires_at'] ?? null]);
}
if ($path === 'client/crashes' && $method === 'GET') {
    $c = require_auth('client');
    out(['crashes' => all('SELECT * FROM crash_reports WHERE user_key=? OR client_username=? ORDER BY id DESC LIMIT 100', [$c['username'], $c['username']])]);
}
if ($path === 'client/crashes/clear' && $method === 'DELETE') {
    $c = require_auth('client');
    exec_sql('DELETE FROM crash_reports WHERE client_username=?', [$c['username']]);
    out(['ok' => true]);
}
if ($path === 'client/toggle-status' && $method === 'POST') {
    $c = require_auth('client');
    $row = one('SELECT * FROM client_accounts WHERE id=?', [$c['id']]);
    $st = $row['status'] === 'active' ? 'banned' : 'active';
    exec_sql('UPDATE client_accounts SET status=? WHERE id=?', [$st, $c['id']]);
    out(['ok' => true, 'status' => $st]);
}
if ($path === 'client/regenerate-key' && $method === 'POST') {
    $c = require_auth('client');
    $key = random_key('FB');
    exec_sql('UPDATE client_accounts SET user_key=? WHERE id=?', [$key, $c['id']]);
    exec_sql('INSERT INTO license_keys (user_key,status,account_type,client_username) VALUES (?,\'active\',\'own\',?)', [$key, $c['username']]);
    out(['ok' => true, 'user_key' => $key]);
}
if ($path === 'client/settings' && $method === 'POST') { require_auth('client'); save_settings($d); out(['ok' => true]); }
if ($path === 'client/telegram' && $method === 'POST') { require_auth('client'); save_settings(['telegram_bot_token' => s($d['telegram_bot_token'] ?? ''), 'telegram_chat_id' => s($d['telegram_chat_id'] ?? '')]); out(['ok' => true]); }
if ($path === 'client/config' && $method === 'POST') { require_auth('client'); save_settings(['anogs_target_package' => s($d['game_pkg'] ?? ''), 'anogs_ret_offsets' => s($d['offsets'] ?? '')]); out(['ok' => true]); }
if ($path === 'client/reset-packages' && $method === 'POST') { require_auth('client'); out(['ok' => true]); }
if ($path === 'client/packages' && $method === 'GET') { require_auth('client'); out(['packages' => []]); }
if (in_array($path, ['client/packages', 'client/packages/save'], true) && $method === 'POST') { require_auth('client'); out(['ok' => true]); }

/* ---------------- device usage (SDK) ---------------- */
if ($path === 'device/use' && $method === 'POST') {
    $key = strtoupper(s($d['key'] ?? '')); $did = s($d['device_id'] ?? '');
    $k = one('SELECT * FROM license_keys WHERE user_key=?', [$key]);
    if (!$k) fail('Key not found', 404);
    $ban = one('SELECT id FROM hwid_blacklist WHERE device_id=?', [$did]);
    if ($ban) fail('Device banned', 403);
    exec_sql('INSERT IGNORE INTO sdk_devices (user_key,device_id,package_name) VALUES (?,?,?)', [$key, $did, s($d['package_name'] ?? '')]);
    if (!$k['first_used_at']) exec_sql('UPDATE license_keys SET first_used_at=NOW(), device_id=? WHERE id=?', [$did, $k['id']]);
    $n = (int)one('SELECT COUNT(*) c FROM sdk_devices WHERE user_key=?', [$key])['c'];
    $max = i($k['max_loaders']);
    if ($max > 0 && $n > $max) fail('Device limit reached', 403);
    out(['ok' => true, 'devices' => $n, 'max_loaders' => $max]);
}

/* ---------------- BLACK-OPNE / MetaSDK activate.php ---------------- */
if (in_array($path, ['activate.php', 'public/activate.php'], true) && $method === 'POST') {
    $st = settings();
    $features = [
        'toggle_expiry' => 1,
        'feature1' => 1,
        'feature2' => 1,
    ];
    $mode = (string) ($st['server_mode'] ?? 'online');
    if (b($st['maintenance'] ?? 0)) {
        out(['status' => 'failed', 'server_mode' => 'maintenance', 'reason' => (string)($st['maintenance_msg'] ?: 'Server under maintenance')] + $features);
    }
    if (b($st['emergency_safe_mode'] ?? 0)) {
        out(['status' => 'failed', 'server_mode' => 'offline', 'reason' => (string)($st['emergency_safe_msg'] ?: 'Server offline')] + $features);
    }
    if (b($st['license_keys_enabled'] ?? 1) === 0) {
        out(['status' => 'failed', 'reason' => 'All keys are disabled by admin'] + $features);
    }
    $key = strtoupper(trim(s($d['user_key'] ?? $d['key'] ?? $d['userkey'] ?? '')));
    $did = trim(s($d['device_id'] ?? $d['serial'] ?? $d['device'] ?? ''));
    $pkg = trim(s($d['package_name'] ?? $d['pkg'] ?? ''));
    if ($key === '') out(['status' => 'failed', 'reason' => 'User key required'] + $features);
    $k = one('SELECT * FROM license_keys WHERE user_key=?', [$key]);
    if (!$k) out(['status' => 'failed', 'reason' => 'Invalid key'] + $features);
    if (!in_array(strtolower(s($k['status'] ?? 'active')), ['active', ''], true)) {
        out(['status' => 'failed', 'reason' => 'Key ' . s($k['status'])] + $features);
    }
    $exp = $k['expires_at'] ? date('Y-m-d H:i:s', strtotime((string)$k['expires_at'])) : '';
    if ($exp !== '' && strtotime($exp) < time()) {
        exec_sql("UPDATE license_keys SET status='expired' WHERE id=?", [i($k['id'])]);
        out(['status' => 'failed', 'reason' => 'KEY EXPIRED', 'expiry' => $exp] + $features);
    }
    if ($did !== '') {
        $known = one('SELECT 1 FROM sdk_devices WHERE user_key=? AND device_id=? LIMIT 1', [$key, $did]);
        $max = i($k['max_loaders'], 1);
        if ($max > 0 && !$known) {
            $n = (int)one('SELECT COUNT(*) c FROM sdk_devices WHERE user_key=?', [$key])['c'];
            if ($n >= $max) out(['status' => 'failed', 'reason' => 'Device limit reached'] + $features);
        }
        exec_sql('INSERT INTO sdk_devices (user_key,device_id,package_name,last_seen) VALUES (?,?,?,NOW()) '
            . 'ON CONFLICT (user_key, device_id) DO UPDATE SET last_seen=NOW(), package_name=EXCLUDED.package_name',
            [$key, $did, $pkg]);
        $devCount = (int)one('SELECT COUNT(*) c FROM sdk_devices WHERE user_key=?', [$key])['c'];
        exec_sql('UPDATE license_keys SET unique_devices=?, first_used_at=COALESCE(first_used_at,NOW()), device_id=COALESCE(device_id,?) WHERE id=?',
            [$devCount, $did, i($k['id'])]);
    }
    log_event('sdk.activate', $key . ' | ' . $did . ' | ' . $pkg);
    out(['status' => 'success', 'message' => '✅ Sdk Activated Successfully', 'expiry' => $exp, 'product_tag' => s($k['product_tag'] ?? '')] + $features);
}

/* ---------------- SDK connect + per-key APK signature policy ---------------- */
if (in_array($path, ['connect', 'public/connect'], true)) out(px_connect($d));

if ($path === 'admin/signatures' && $method === 'GET') {
    require_auth();
    out([
        'keys' => all('SELECT id,user_key,product_tag,status,signature_mode,signature_sha256,signature_bound_at,signature_last_seen,bound_packages FROM license_keys ORDER BY id DESC LIMIT 500'),
        'attestations' => all('SELECT user_key,device_id,signature_sha256,verdict,detail,created_at FROM signature_attestations ORDER BY id DESC LIMIT 100'),
    ]);
}
if ($path === 'admin/signature/audit' && $method === 'GET') {
    require_auth();
    out(['audit' => all('SELECT * FROM signature_attestations ORDER BY id DESC LIMIT 300')]);
}
if ($path === 'admin/signatures/set' && $method === 'POST') {
    require_auth();
    $id = i($d['id'] ?? 0);
    $uk = strtoupper(trim(s($d['user_key'] ?? '')));
    $row = $id ? one('SELECT id FROM license_keys WHERE id=? LIMIT 1', [$id])
               : ($uk !== '' ? one('SELECT id FROM license_keys WHERE user_key=? LIMIT 1', [$uk]) : null);
    if (!$row) fail('Key not found', 404);
    $mode = strtolower(s($d['signature_mode'] ?? 'any'));
    if (!in_array($mode, ['any', 'auto', 'custom'], true)) fail('signature_mode must be any/auto/custom');
    $hashes = px_sig_list($d['signature_sha256'] ?? $d['signatures'] ?? '');
    if ($mode === 'custom' && !$hashes) fail('Custom mode needs at least one SHA-256');
    exec_sql('UPDATE license_keys SET signature_mode=?, signature_sha256=?, signature_bound_at=? WHERE id=?', [
        $mode, implode(',', $hashes), ($mode === 'auto' && !$hashes) ? null : date('Y-m-d H:i:s'),
        i($row['id']),
    ]);
    log_event('signature.policy', 'key ' . i($row['id']) . ' -> ' . $mode . ' [' . implode(',', $hashes) . ']');
    out(['ok' => true, 'signature_mode' => $mode, 'signature_sha256' => $hashes]);
}
if ($path === 'admin/signatures/bind' && $method === 'POST') {
    require_auth();
    $sha = px_sig_norm($d['signature_sha256'] ?? '');
    if ($sha === '') fail('Valid 64-char SHA-256 required');
    $id = i($d['id'] ?? 0);
    $uk = strtoupper(trim(s($d['user_key'] ?? '')));
    $row = $id ? one('SELECT id FROM license_keys WHERE id=? LIMIT 1', [$id])
               : ($uk !== '' ? one('SELECT id FROM license_keys WHERE user_key=? LIMIT 1', [$uk]) : null);
    if (!$row) fail('Key not found', 404);
    exec_sql("UPDATE license_keys SET signature_mode='custom', signature_sha256=?, signature_bound_at=NOW(), signature_last_seen=? WHERE id=?", [$sha, $sha, i($row['id'])]);
    log_event('signature.bind', $sha);
    out(['ok' => true, 'signature_sha256' => $sha]);
}

/* ---------------- published app files (CI auto-update) ---------------- */
if ($path === 'admin/files' && $method === 'GET') {
    require_auth();
    out(['files' => all('SELECT * FROM panel_files ORDER BY id DESC')]);
}
if ($path === 'admin/files' && $method === 'POST') {
    require_auth();
    $title = substr(s($d['title'] ?? ''), 0, 120);
    $version = substr(s($d['version'] ?? ''), 0, 30);
    $url = s($d['download_url'] ?? '');
    $type = substr(s($d['file_type'] ?? 'apk'), 0, 30) ?: 'apk';
    if ($title === '' || $version === '' || !preg_match('#^https://\S+$#', $url)) fail('Invalid file record');
    exec_sql('INSERT INTO panel_files (title,version,file_type,download_url,changelog,force_update) VALUES (?,?,?,?,?,?)', [
        $title, $version, $type, $url, substr(s($d['changelog'] ?? ''), 0, 500), b($d['force_update']),
    ]);
    log_event('file.publish', $title . ' ' . $version);
    out(['ok' => true]);
}
if (preg_match('#^admin/files/(\d+)$#', $path, $m) && $method === 'DELETE') {
    require_auth();
    exec_sql('DELETE FROM panel_files WHERE id=?', [(int)$m[1]]);
    out(['ok' => true]);
}

fail('Endpoint not found: ' . $path, 404);
