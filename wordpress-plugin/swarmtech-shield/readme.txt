=== SwarmTech Shield ===
Contributors: swarmtech
Tags: security, firewall, bots, login protection, brute force
Requires at least: 5.6
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 1.0.0
License: MIT

Screens logins, the admin area, forms, comments, XML-RPC and the REST API with SwarmTech Shield before WordPress handles them.

== Description ==

SwarmTech Shield checks each sensitive request against your Shield rules, blocklist and threat lists. Blocked visitors get a 403 page, floods get a 429, and everything is logged in your Shield console.

* No code: paste your screening key under Settings > SwarmTech Shield.
* Sensitive pages only by default, so normal page views stay fast and don't use your plan.
* Fails open: if Shield can't be reached the site keeps working (optionally pause sign-ins instead).
* Behind Cloudflare, the visitor's real address is used automatically, and the header can't be forged.
* Passwords, tokens and card fields are never sent to Shield.

You can also set the key in wp-config.php: `define('SWARMTECH_SHIELD_SCREENING_KEY', 'sts_...');`

== Installation ==

1. In WordPress, go to Plugins > Add New > Upload Plugin and choose swarmtech-shield.zip.
2. Click Install Now, then Activate.
3. Go to Settings > SwarmTech Shield, paste your screening key and click Save.
4. Click Test the connection.

== Changelog ==

= Unreleased =
* Forwards a mobile app's X-Shield-Device header so device posture rules apply.

= 1.0.0 =
* First release.
