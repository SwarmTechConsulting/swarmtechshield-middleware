# SwarmTech Shield for WordPress

A plugin that screens logins, the admin area, forms, comments, XML-RPC and the REST API with SwarmTech Shield. Site owners install it from the WordPress dashboard and paste their screening key; no code.

- **Sensitive pages only** by default (each screened request is one call to Shield): `wp-login.php`, `xmlrpc.php`, `/wp-admin` for visitors who aren't signed in, the REST API (writes, or anyone not signed in), and form or comment posts from visitors who aren't signed in. "Every visit" is an option.
- **Fails open** if Shield can't be reached within 1.5 s (optionally pauses sign-ins instead).
- **Visitor IP:** behind Cloudflare, `CF-Connecting-IP` is used only when the request really comes from Cloudflare's ranges. Options for a plain connection or `X-Forwarded-For` (right-most entry).
- **Never sent:** form fields whose names look like passwords, tokens, nonces, keys or card details.
- Blocked and throttled answers are cached per visitor and page for 60 s. Allowed answers are never cached.
- `?shield-setup-check=…` is always screened, so the console's "Check my site" sees the plugin working.
- The key can also come from `wp-config.php`: `define('SWARMTECH_SHIELD_SCREENING_KEY', 'sts_...');`

Build the zip WordPress accepts:

```sh
cd wordpress-plugin && zip -r swarmtech-shield.zip swarmtech-shield
```

Tests (WordPress stubbed): `php wordpress-plugin/tests/run.php`
