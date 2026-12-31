<?php
declare(strict_types=1);
// Security port of the KAMLESHMODZZ console: signature policy + connect contract.
// Included by api.php; never served directly (blocked by .htaccess FilesMatch).

function px_sig_norm(mixed $v): string {
    $x = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', s($v)) ?? '');
    return preg_match('/^[0-9A-F]{64}$/', $x) ? $x : '';
}
function px_sig_list(mixed $v): array {
    $out = [];
    if (is_array($v)) $parts = $v;
    else $parts = preg_split('/[\s,;|]+/', s($v)) ?: [];
    foreach ($parts as $p) { $h = px_sig_norm($p); if ($h !== '') $out[$h] = $h; }
    return array_values($out);
}
function px_sig_attest(string $key, string $did, string $pkg, string $sha, string $verdict, string $detail = ''): void {
    try {
        exec_sql('INSERT INTO signature_attestations (user_key,device_id,package_name,signature_sha256,verdict,detail) VALUES (?,?,?,?,?,?)',
            [$key, $did, $pkg, $sha, $verdict, substr($detail, 0, 500)]);
    } catch (PDOException $e) {}
}

/* V3 signing is optional at deploy time: the SDK always verifies the signed
 * response when the panel returns it, and the panel only signs when the private
 * key matching sdk-v3-public-trust.json has been installed on the host. */
function px_v3_key_id(): string {
    if (defined('SDK_V3_KEY_ID')) return s(constant('SDK_V3_KEY_ID'));
    return 'parallaxbox-v3-default';
}
function px_v3_signing_key(): mixed {
    static $cached = false;
    if ($cached !== false) return $cached;
    $pem = (string)(getenv('SDK_V3_PRIVATE_KEY_PEM') ?: '');
    if ($pem === '' && defined('SDK_V3_PRIVATE_KEY_FILE')) {
        $file = s(constant('SDK_V3_PRIVATE_KEY_FILE'));
        if ($file !== '' && is_file($file)) $pem = (string)file_get_contents($file);
    }
    $key = $pem !== '' ? openssl_pkey_get_private($pem) : false;
    return $cached = ($key ?: null);
}
function px_v3_sign(string $canonical, mixed $key): string {
    $signature = '';
    if ($key !== null && openssl_sign($canonical, $signature, $key, OPENSSL_ALGO_SHA256)) {
        return base64_encode($signature);
    }
    return '';
}

function px_connect(array $d): array {
    if (rate_limited('connect:' . client_ip_hash(), 80, 60))
        return ['status' => false, 'reason' => 'RATE_LIMITED', 'message' => 'Too many connect attempts.'];
    $key = strtoupper(trim(s($d['user_key'] ?? $d['key'] ?? $d['userkey'] ?? $d['license_key'] ?? '')));
    $did = trim(s($d['serial'] ?? $d['uuid'] ?? $d['device'] ?? $d['device_id'] ?? ''));
    $pkg = trim(s($d['pkg'] ?? $d['package'] ?? $d['package_name'] ?? ''));
    $game = strtolower(trim(s($d['game'] ?? $d['gamename'] ?? $d['game_pkg'] ?? $d['game_package'] ?? '')));
    $sig = strtoupper(trim(s($_SERVER['HTTP_X_APP_SIGNATURE'] ?? $d['app_sig'] ?? $d['app_signature'] ?? '')));
    $clientVersion = i($d['sdk_version'] ?? 0);
    $secret = strtolower(trim(s($_SERVER['HTTP_X_INSTALL_SECRET'] ?? $d['install_secret'] ?? '')));
    if (!preg_match('/^[a-f0-9]{64}$/', $secret)) {
        if ($clientVersion >= 3) {
            return ['status' => false, 'reason' => 'INSTALL_SECRET_REQUIRED',
                'message' => 'A valid install secret is required for SDK v3.'];
        }
        $secret = bin2hex(random_bytes(32));
    }
    $observed = px_sig_norm($sig);
    $proof = s($d['user_key_proof'] ?? '');
    $devicePub = s($d['device_public_key'] ?? '');
    $requestPackage = trim(s($d['package_name'] ?? $d['pkg'] ?? ''));
    $timestamp = i($d['timestamp'] ?? 0);
    $nonce = trim(s($d['nonce'] ?? ''));
    $requestNonce = $nonce;
    if ($clientVersion >= 3 || $proof !== '' || $devicePub !== '') {
        if ($proof === '' || $devicePub === '' || $timestamp <= 0 || $nonce === '') {
            return ['status' => false, 'reason' => 'DEVICE_PROOF_REQUIRED',
                'message' => 'Signed device proof, timestamp and nonce are required.'];
        }
        if (abs(time() - $timestamp) > 300) {
            return ['status' => false, 'reason' => 'STALE_DEVICE_PROOF',
                'message' => 'Activation request is outside the accepted time window.'];
        }
        try {
            $replay = one('SELECT id FROM sdk_connect_nonces WHERE nonce=? AND device_id=? LIMIT 1',
                [$nonce, $did]);
            if ($replay) {
                return ['status' => false, 'reason' => 'DEVICE_PROOF_REPLAY',
                    'message' => 'Activation nonce was already used.'];
            }
        } catch (PDOException $e) {
            // Older deployments without the table stay usable; proof is still verified.
        }
        $canonical = implode("\n", [
            '3', $key, $requestPackage, $did,
            px_sig_norm($d['app_sig'] ?? $d['app_signature_sha256'] ?? $sig),
            (string)$timestamp, $nonce, '3',
        ]);
        $deviceKey = base64_decode($devicePub, true) ?: '';
        $proofBytes = base64_decode($proof, true) ?: '';
        // PHP needs PEM here, not the raw X.509 DER the SDK sends. Without the
        // wrapper every genuine device proof is rejected as DEVICE_PROOF_INVALID.
        $devicePem = $deviceKey !== ''
            ? "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($deviceKey), 64, "\n")
                . "-----END PUBLIC KEY-----\n" : '';
        $verifyKey = $devicePem !== '' ? openssl_pkey_get_public($devicePem) : false;
        $verified = ($verifyKey !== false && $proofBytes !== '')
            ? openssl_verify($canonical, $proofBytes, $verifyKey, OPENSSL_ALGO_SHA256) : -1;
        if ($verified !== 1) return ['status' => false, 'reason' => 'DEVICE_PROOF_INVALID',
            'message' => 'Device key proof rejected.'];
        try {
            exec_sql('INSERT INTO sdk_connect_nonces (nonce,device_id,user_key) VALUES (?,?,?)',
                [$nonce, $did, $key]);
        } catch (PDOException $e) {}
        $deviceFingerprint = hash('sha256', $deviceKey);
    } else {
        $deviceFingerprint = '';
    }
    $settings = settings();

    if (b($settings['maintenance'] ?? 0))
        return ['status' => false, 'reason' => (string)($settings['maintenance_msg'] ?? 'Maintenance'), 'message' => (string)($settings['maintenance_msg'] ?? 'Under maintenance')];
    if (b($settings['license_keys_enabled'] ?? 1) === 0)
        return ['status' => false, 'reason' => 'LICENSE_SYSTEM_DISABLED', 'message' => 'License system disabled by owner.'];
    if (b($settings['emergency_safe_mode'] ?? 0))
        return ['status' => false, 'reason' => 'SAFE_MODE_ACTIVE', 'message' => (string)($settings['emergency_safe_msg'] ?? 'Safe mode active.')];

    if ($did !== '') {
        $ban = one('SELECT id FROM hwid_blacklist WHERE device_id=? LIMIT 1', [$did]);
        if ($ban) return ['status' => false, 'reason' => 'DEVICE_BANNED', 'message' => 'Device blacklisted.'];
    }
    $permFiles = s($_SERVER['HTTP_X_PERM_FILES'] ?? $d['perm_files'] ?? '1');
    $permOverlay = s($_SERVER['HTTP_X_PERM_OVERLAY'] ?? $d['perm_overlay'] ?? '1');
    if ($permFiles === '0' || $permOverlay === '0')
        return ['status' => false, 'reason' => 'PERMISSIONS_REQUIRED', 'message' => 'All Files Access and Display Over Apps are required.'];

    if ($key === '') return ['status' => false, 'reason' => 'KEY REQUIRED', 'message' => 'License key missing.'];
    $k = one('SELECT * FROM license_keys WHERE user_key=? LIMIT 1', [$key]);
    if (!$k) return ['status' => false, 'reason' => 'INVALID KEY', 'message' => 'License key does not exist.'];
    if (($k['status'] ?? '') === 'banned') return ['status' => false, 'reason' => 'KEY BANNED', 'message' => 'Key banned.'];

    /* ---- per-key APK signature pinning ---- */
    $mode = strtolower(s($k['signature_mode'] ?? $settings['signature_mode'] ?? 'any'));
    if (!in_array($mode, ['any', 'auto', 'custom'], true)) $mode = 'any';
    $bound = px_sig_list($k['signature_sha256'] ?? '');
    $global = px_sig_list($settings['signature_sha256'] ?? '');
    $allowed = ($mode === 'custom') ? ($bound ?: $global) : $bound;
    $strict = $mode !== 'any';

    if ($strict) {
        if ($observed === '') {
            px_sig_attest($key, $did, $pkg ?: $game, '', 'MISSING', 'mode=' . $mode);
            return ['status' => false, 'reason' => 'UPDATE_REQUIRED',
                'message' => 'Security signature attestation missing. Update the loader.',
                'security' => ['enforce' => true, 'signature_mode' => $mode, 'action' => 'update_required', 'observed_signature' => $observed]];
        }
        $ok = false;
        if ($mode === 'auto') {
            if (!$bound) {
                $ok = true;
                exec_sql('UPDATE license_keys SET signature_sha256=?, signature_bound_at=NOW(), signature_last_seen=? WHERE id=?', [implode(',', [$observed]), $observed, i($k['id'])]);
                $allowed = [$observed];
                log_event('signature.bind', $observed . ' auto-bound to ' . $key);
            } else $ok = in_array($observed, $allowed, true);
        } else {
            $ok = count($allowed) > 0 && in_array($observed, $allowed, true);
        }
        if ($ok) {
            exec_sql('UPDATE license_keys SET signature_last_seen=? WHERE id=?', [$observed, i($k['id'])]);
            px_sig_attest($key, $did, $pkg ?: $game, $observed, 'ACCEPTED', 'mode=' . $mode . ' allowed=' . implode(',', $allowed));
        } else {
            px_sig_attest($key, $did, $pkg ?: $game, $observed, 'REJECTED', 'mode=' . $mode . ' allowed=' . implode(',', $allowed));
            return ['status' => false, 'reason' => 'CRITICAL_SECURITY_BREACH', 'is_banned' => true,
                'message' => 'Unauthorized APK signature.',
                'security' => ['enforce' => true, 'signature_mode' => $mode, 'expected_signatures' => $allowed, 'observed_signature' => $observed]];
        }
    }

    if (!$k['first_used_at']) {
        exec_sql('UPDATE license_keys SET first_used_at=NOW(), device_id=? WHERE id=?', [$did, i($k['id'])]);
        $k['first_used_at'] = date('Y-m-d H:i:s');
        $k['expires_at'] = date('Y-m-d H:i:s', time() + i($k['duration_days'], 30) * 86400);
    } elseif (!empty($k['expires_at']) && strtotime((string)$k['expires_at']) < time()) {
        exec_sql("UPDATE license_keys SET status='expired' WHERE id=?", [i($k['id'])]);
        return ['status' => false, 'reason' => 'KEY EXPIRED', 'message' => 'Key expired.'];
    }

    if ($did !== '') {
        exec_sql('INSERT INTO sdk_devices (user_key,device_id,package_name,last_seen) VALUES (?,?,?,NOW()) '
            . 'ON DUPLICATE KEY UPDATE last_seen=NOW(), package_name=VALUES(package_name)', [$key, $did, $pkg]);
    }
    $devCount = (int)(one('SELECT COUNT(*) c FROM sdk_devices WHERE user_key=?', [$key])['c'] ?? 0);
    exec_sql('UPDATE license_keys SET unique_devices=? WHERE id=?', [$devCount, i($k['id'])]);

    /* ---- package binding ---- */
    $boundPkgs = json_arr($k['bound_packages'] ?? '[]');
    $configs = json_arr($k['package_configs'] ?? '[]');
    if ($boundPkgs) {
        $hit = false;
        foreach ($boundPkgs as $bp) {
            if ($bp === '*' || $bp === 'any') { $hit = true; break; }
            if ($bp !== '' && (str_contains($pkg, $bp) || str_contains($game, $bp) || str_contains($bp, $pkg))) { $hit = true; break; }
        }
        if (!$hit) return ['status' => false, 'reason' => 'PACKAGE_NOT_AUTHORIZED', 'message' => 'Package not bound to this key.'];
    }
    $slot = null;
    foreach ($configs as $c) {
        if (($c['is_active'] ?? true) === false) continue;
        $g = s($c['game_pkg'] ?? $c['package_name'] ?? '');
        if ($g !== '' && ($g === '*' || $g === $game || $g === $pkg || str_contains($game, $g))) { $slot = $c; break; }
    }
    if (!$slot && $configs) $slot = $configs[0];
    $slot = is_array($slot) ? $slot : [];

    $plugin = s($slot['plugin_url'] ?? $k['plugin_url'] ?? $settings['plugin_url'] ?? '');
    $plugin2 = s($slot['plugin_url_2'] ?? '');
    $soc = s($slot['soc_url'] ?? '');
    $soc2 = s($slot['soc_url_2'] ?? '');
    $updateUrl = s($slot['update_apk_url'] ?? $k['update_apk_url'] ?? $settings['update_apk_url'] ?? '');
    $updateVer = s($slot['update_version'] ?? $k['update_version'] ?? $settings['version'] ?? '1.0.0') ?: '1.0.0';
    $offsetRow = null;
    if ($game !== '') {
        try { $offsetRow = one('SELECT offsets,build_id,game_pkg FROM game_offsets WHERE game_pkg=? AND enabled=1 ORDER BY id DESC LIMIT 1', [$game]); } catch (PDOException $e) {}
    }

    $nonce = bin2hex(random_bytes(16));
    $proof = hash_hmac('sha256', $nonce . '|' . $did . '|' . $key . '|' . $observed, hex2bin($secret));
    $serverTime = time();
    $leaseExpiresAt = $serverTime + 1800;
    $sessionId = bin2hex(random_bytes(16));
    $requestId = trim(s($d['request_id'] ?? $requestNonce));
    $keyId = px_v3_key_id();
    $signingPolicy = $mode === 'auto' ? 'AUTO' : ($mode === 'custom' ? 'SPECIFIC' : 'ANY');
    $responseCanonical = implode("\n", [
        '3', $keyId, $requestId, $sessionId, $observed,
        $pkg, (string)$serverTime, (string)$leaseExpiresAt,
    ]);
    $signingKey = px_v3_signing_key();
    $responseSignature = px_v3_sign($responseCanonical, $signingKey);
    $identityCanonical = implode("\n", [
        'sdk-panel-v3-identity', $keyId, $observed, $pkg, $observed,
        $deviceFingerprint, $sessionId, $requestId, (string)$leaseExpiresAt,
        (string)$serverTime, 'SPECIFIC', $signingPolicy, 'LIMITED', '3',
    ]);
    $identitySignature = px_v3_sign($identityCanonical, $signingKey);

    return [
        'status' => true,
        'data' => [
            'token' => 'PX_' . $key . '_' . time(),
            'server_time' => $serverTime,
            'lease_expires_at' => $leaseExpiresAt,
            'session_id' => $sessionId,
            'request_id' => $requestId,
            'device_key_fingerprint' => $deviceFingerprint,
            'authorized_package' => $pkg,
            'authorized_signing_sha256' => $observed,
            'package_policy' => 'SPECIFIC',
            'signing_policy' => $signingPolicy,
            'device_policy' => 'LIMITED',
            'sdk_version' => 3,
            'response_canonical' => $responseCanonical,
            'response_signature' => $responseSignature,
            'identity_canonical' => $identityCanonical,
            'identity_signature' => $identitySignature,
            'v3_signed' => $responseSignature !== '',
            'rng' => random_int(0, 999999999),
            'exp' => !empty($k['expires_at']) ? date('Y-m-d H:i:s', strtotime((string)$k['expires_at'])) : '2099-12-31 23:59:59',
            'mod_name' => s($settings['app_name'] ?? 'KAMLESHMODZZ'),
            'version' => s($settings['version'] ?? '1.0.0'),
            'plugin_url' => $plugin, 'plugin_url_2' => $plugin2,
            'soc_url' => $soc, 'soc_url_2' => $soc2, 'socu64_url' => $soc, 'daemon_url' => $soc,
            'delay_ms' => i($slot['delay_ms'] ?? 0),
            'plugins' => [
                ...($plugin ? [['type' => 'so', 'slot' => 1, 'url' => $plugin, 'delay_ms' => 0]] : []),
                ...($plugin2 ? [['type' => 'so', 'slot' => 2, 'url' => $plugin2, 'delay_ms' => i($slot['delay_ms'] ?? 1000)]] : []),
                ...($soc ? [['type' => 'socu64', 'slot' => 1, 'url' => $soc, 'target_path' => '/storage/emulated/0/lib/socu64', 'delay_ms' => 0]] : []),
                ...($soc2 ? [['type' => 'socu64', 'slot' => 2, 'url' => $soc2, 'delay_ms' => 0]] : []),
            ],
            'so_sha256' => px_sig_norm($k['so_sha256'] ?? $settings['so_sha256'] ?? ''),
            'so_token' => 'SO_' . base64_encode($key) . '_' . time(),
            'so_security' => ['in_memory_only' => true, 'anti_dump' => true, 'memfd_load' => true, 'protect_source' => 'sdk_panel'],
            'config' => json_arr($k['developer_config'] ?? '{}'),
            'anogs_target_package' => s($offsetRow['game_pkg'] ?? $game ?: 'com.pubg.imobile'),
            'anogs_ret_offsets' => s($offsetRow['offsets'] ?? $settings['anogs_ret_offsets'] ?? ''),
            'anogs_build_id' => s($offsetRow['build_id'] ?? $settings['anogs_build_id'] ?? ''),
            'watermark' => ['enabled' => false, 'text' => '', 'subtext' => '', 'position' => 'top-center', 'color' => '#00FF88', 'opacity' => 0.85],
            'is_beta' => false, 'max_loaders' => i($k['max_loaders'], 1),
            'bound_packages' => $boundPkgs, 'unique_devices' => $devCount,
            'update' => ['has_update' => $updateUrl !== '', 'latest_version' => $updateVer,
                'apk_url' => $updateUrl, 'changelog' => s($k['update_changelog'] ?? $settings['update_changelog'] ?? ''), 'force_update' => false],
            'notice' => ['id' => i($settings['broadcast_notice_id'] ?? 0), 'message' => s($settings['broadcast_notice'] ?? '')],
            'sdk_security' => [
                'enforce' => $strict, 'signature_mode' => $mode,
                'allowed_signatures' => $strict ? $allowed : [], 'observed_signature' => $observed,
                'device_id' => $did, 'user_key' => $key, 'nonce' => $nonce, 'proof' => $proof,
            ],
            'message' => 'SDK authenticated successfully',
        ],
    ];
}
