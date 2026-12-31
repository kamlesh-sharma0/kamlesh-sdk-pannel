# Parallax Box PHP Panel

Optional self-hosted control panel for client, plugin and APK records. Designed
for cPanel-style shared hosting (PHP 8.x + MySQL/MariaDB).

**Important:** this panel is not used by SDK activation since 2026-12-10.
The SDK makes no activation request. Deploy it only if the operator wants these
administrative records.

## Deploy

1. Copy this `SDKPannel/` directory to the docroot (e.g. `~/ParallaxBox/public`).
2. `cp config.example.php config.php` and set DB credentials + admin password.
   `config.php` is gitignored and must stay outside version control.
3. Import `schema.sql` via phpMyAdmin, or open `/setup.php` once to create the
   tables and seed the admin account. `setup.php` deletes itself after use.
4. Create `private/uploads/` (one level above docroot if possible) and make it
   writable by PHP but not web-readable.
5. Visit `/` and log in with `ADMIN_USER` / `ADMIN_PASSWORD` from `config.php`.

## Notes

- `.htaccess` denies direct access to `config.php`, `lib.php`, `schema.sql` and
  dotfiles, and forces security headers on `index.php`.
- All API traffic should be served over HTTPS.
- Do not commit `config.php`, tokens or uploaded payloads.
