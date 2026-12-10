<?php
// Minimal checks for the plugin's request logic, with WordPress stubbed out.
// Run: php wordpress-plugin/tests/run.php
define('ABSPATH', __DIR__);
$GLOBALS['opts'] = array(); $GLOBALS['logged_in'] = false; $GLOBALS['transients'] = array(); $GLOBALS['remote'] = null; $GLOBALS['sent'] = null;
function add_action() {} function add_filter() {} function is_admin() { return false; }
function wp_parse_args($a, $d) { return array_merge($d, (array) $a); }
function get_option($k, $d = false) { return isset($GLOBALS['opts'][$k]) ? $GLOBALS['opts'][$k] : $d; }
function wp_unslash($v) { return $v; }
function wp_parse_url($u, $c = -1) { return parse_url($u, $c); }
function is_user_logged_in() { return $GLOBALS['logged_in']; }
function get_transient($k) { return isset($GLOBALS['transients'][$k]) ? $GLOBALS['transients'][$k] : false; }
function set_transient($k, $v) { $GLOBALS['transients'][$k] = $v; }
function wp_json_encode($v) { return json_encode($v); }
function wp_remote_post($u, $a) { $GLOBALS['sent'] = json_decode($a['body'], true); return $GLOBALS['remote']; }
class WP_Error { function get_error_message() { return "timed out"; } }
function is_wp_error($r) { return $r instanceof WP_Error; }
function wp_remote_retrieve_response_code($r) { return $r['code']; }
function wp_remote_retrieve_body($r) { return $r['body']; }
function plugin_basename($f) { return basename($f); }
require __DIR__ . '/../swarmtech-shield/swarmtech-shield.php';

$fails = 0;
function check($name, $cond) { global $fails; echo ($cond ? "ok   " : "FAIL ") . $name . "\n"; if (!$cond) $fails++; }
function req($method, $uri, $server = array(), $post = array(), $get = array()) {
  $_SERVER = array_merge(array('REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'REMOTE_ADDR' => '198.51.100.7'), $server);
  $_POST = $post; $_GET = $get; $_REQUEST = array_merge($get, $post);
}
$s = SwarmTech_Shield::defaults(); $s['key'] = 'sts_test';

req('GET', '/'); check('plain page view is not screened', !SwarmTech_Shield::should_screen($s));
req('GET', '/wp-login.php'); check('login page is screened', SwarmTech_Shield::should_screen($s));
req('POST', '/xmlrpc.php'); check('xmlrpc is screened', SwarmTech_Shield::should_screen($s));
req('POST', '/contact/', array(), array('name' => 'A')); check('visitor form post is screened', SwarmTech_Shield::should_screen($s));
$GLOBALS['logged_in'] = true;
req('GET', '/wp-admin/edit.php'); check('signed-in admin pages are not screened', !SwarmTech_Shield::should_screen($s));
req('GET', '/wp-json/wp/v2/posts'); check('signed-in REST reads are not screened', !SwarmTech_Shield::should_screen($s));
req('POST', '/wp-json/wp/v2/posts'); check('signed-in REST writes are screened', SwarmTech_Shield::should_screen($s));
$GLOBALS['logged_in'] = false;
req('GET', '/wp-admin/'); check('signed-out admin is screened', SwarmTech_Shield::should_screen($s));
req('GET', '/?rest_route=/wp/v2/users', array(), array(), array('rest_route' => '/wp/v2/users')); check('rest_route form is screened', SwarmTech_Shield::should_screen($s));
req('POST', '/wp-admin/admin-ajax.php', array(), array('action' => 'heartbeat')); check('heartbeat is skipped', !SwarmTech_Shield::should_screen($s));
req('GET', '/wp-cron.php'); check('cron is skipped', !SwarmTech_Shield::should_screen($s));
req('GET', '/?shield-setup-check=abc', array(), array(), array('shield-setup-check' => 'abc')); check('setup check is always screened', SwarmTech_Shield::should_screen($s));
$e = $s; $e['scope'] = 'everything'; req('GET', '/'); check('everything mode screens page views', SwarmTech_Shield::should_screen($e));

req('GET', '/', array('REMOTE_ADDR' => '172.70.1.1', 'HTTP_CF_CONNECTING_IP' => '203.0.113.5'));
check('auto trusts CF header from Cloudflare', SwarmTech_Shield::client_ip($s) === '203.0.113.5');
req('GET', '/', array('REMOTE_ADDR' => '198.51.100.7', 'HTTP_CF_CONNECTING_IP' => '203.0.113.5'));
check('auto ignores a forged CF header', SwarmTech_Shield::client_ip($s) === '198.51.100.7');
req('GET', '/', array('REMOTE_ADDR' => '2606:4700:10::1', 'HTTP_CF_CONNECTING_IP' => '2001:db8::5'));
check('IPv6 Cloudflare range', SwarmTech_Shield::client_ip($s) === '2001:db8::5');
$f = $s; $f['ip'] = 'forwarded';
req('GET', '/', array('HTTP_X_FORWARDED_FOR' => '1.2.3.4, 203.0.113.9'));
check('forwarded uses the right-most entry', SwarmTech_Shield::client_ip($f) === '203.0.113.9');

req('POST', '/wp-login.php', array('CONTENT_TYPE' => 'application/x-www-form-urlencoded'), array('log' => 'admin', 'pwd' => 'hunter2', 'card_number' => '4111'));
$p = SwarmTech_Shield::request_payload($s);
check('passwords and card fields are redacted', strpos($p['body_sample'], 'hunter2') === false && strpos($p['body_sample'], '4111') === false && strpos($p['body_sample'], 'log=admin') !== false);
check('payload carries key, ip, method, path', $p['screening_key'] === 'sts_test' && $p['source_ip'] === '198.51.100.7' && $p['method'] === 'POST' && $p['path'] === '/wp-login.php');

$GLOBALS['remote'] = array('code' => 200, 'body' => '{"verdict":"allowed"}');
$r = SwarmTech_Shield::call_shield($s, $p); check('allowed verdict parsed', $r['ok'] && $r['data']['verdict'] === 'allowed');
$GLOBALS['remote'] = array('code' => 401, 'body' => '{"error":"invalid_key"}');
$r = SwarmTech_Shield::call_shield($s, $p); check('bad key is not ok, with status', !$r['ok'] && $r['status'] === 401);
$GLOBALS["remote"] = new WP_Error();
$r = SwarmTech_Shield::call_shield($s, $p); check('network failure is not ok, no status', !$r['ok'] && empty($r['status']));

echo $fails ? "\n$fails failed\n" : "\nall passed\n";
exit($fails ? 1 : 0);
