<?php
declare(strict_types=1);
// KAMLESHMODZZ Panel — copy to config.php and fill in real values.
// config.php is gitignored; never commit live credentials.
const DB_HOST = 'localhost';
const DB_NAME = 'your_db_name';
const DB_USER = 'your_db_user';
const DB_PASS = 'change_me';
const APP_NAME = 'KAMLESHMODZZ';
const APP_VERSION = '1.0.0';
const ADMIN_USER = 'admin';
const ADMIN_PASSWORD = 'change_me';
const TOKEN_TTL = 604800;
const UPLOAD_DIR = __DIR__ . '/../private/uploads';

// Optional V3 response signing. The private key must match
// panels/sdk-panel/sdk-v3-public-trust.json shipped with the SDK. Keep this file
// outside Git and readable only by the PHP user on the host.
const SDK_V3_KEY_ID = 'parallaxbox-v3-default';
const SDK_V3_PRIVATE_KEY_FILE = __DIR__ . '/private/sdk-v3-private.pem';
