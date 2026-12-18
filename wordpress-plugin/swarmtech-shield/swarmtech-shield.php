<?php
/**
 * Plugin Name:       SwarmTech Shield
 * Plugin URI:        https://swarmtechshield.com
 * Description:       Screens logins, the admin area, forms, comments, XML-RPC and the REST API with SwarmTech Shield before WordPress handles them. Paste your screening key under Settings > SwarmTech Shield.
 * Version:           1.0.0
 * Requires at least: 5.6
 * Requires PHP:      7.4
 * Author:            Swarm Technologies
 * License:           MIT
 * Text Domain:       swarmtech-shield
 */

if (!defined('ABSPATH')) {
    exit;
}

define('SWARMTECH_SHIELD_VERSION', '1.0.0');
define('SWARMTECH_SHIELD_DEFAULT_URL', 'https://swarmtechshield.com/functions/screenRequest');

final class SwarmTech_Shield
{
    const OPTION = 'swarmtech_shield';
    const PAGE = 'swarmtech-shield';

    // Cloudflare's published ranges (https://www.cloudflare.com/ips/). CF-Connecting-IP is
    // trusted only when the request really comes from one of these, so it can't be forged.
    const CLOUDFLARE_RANGES = array(
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
        '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
        '2a06:98c0::/29', '2c0f:f248::/32',
    );

    // Never sent to Shield in a form sample.
    const SECRET_FIELDS = '/pass|pwd|token|secret|card|cvc|cvv|nonce|key/i';

    public static function init()
    {
        add_action('init', array(__CLASS__, 'screen'), 0);
        if (is_admin()) {
            add_action('admin_menu', array(__CLASS__, 'menu'));
            add_action('admin_init', array(__CLASS__, 'register_settings'));
            add_action('admin_notices', array(__CLASS__, 'notice'));
            add_filter('plugin_action_links_' . plugin_basename(__FILE__), array(__CLASS__, 'action_links'));
        }
    }

    public static function defaults()
    {
        return array(
            'key' => '',
            'scope' => 'sensitive', // sensitive | everything
            'fail' => 'open',       // open | closed_login
            'ip' => 'auto',         // auto | remote | cloudflare | forwarded
            'url' => SWARMTECH_SHIELD_DEFAULT_URL,
        );
    }

    public static function settings()
    {
        $s = wp_parse_args((array) get_option(self::OPTION, array()), self::defaults());
        if (defined('SWARMTECH_SHIELD_SCREENING_KEY') && SWARMTECH_SHIELD_SCREENING_KEY) {
            $s['key'] = (string) SWARMTECH_SHIELD_SCREENING_KEY;
        }
        return $s;
    }

    // ---------------------------------------------------------------- screening

    private static function path()
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '/';
        return substr($uri, 0, 2000);
    }

    private static function method()
    {
        return isset($_SERVER['REQUEST_METHOD']) ? strtoupper(substr((string) $_SERVER['REQUEST_METHOD'], 0, 12)) : 'GET';
    }

    private static function is_setup_check()
    {
        return isset($_GET['shield-setup-check']);
    }

    // What counts as sensitive: logins, password resets, the admin area for visitors who
    // aren't signed in, XML-RPC, the REST API (writes, or anyone not signed in), and any
    // form or comment sent by a visitor who isn't signed in.
    public static function should_screen($s)
    {
        if (self::is_setup_check()) {
            return true;
        }
        if (defined('DOING_CRON') && DOING_CRON) {
            return false;
        }
        $path = strtolower((string) wp_parse_url(self::path(), PHP_URL_PATH));
        $method = self::method();
        if (strpos($path, 'wp-cron.php') !== false) {
            return false;
        }
        if (strpos($path, 'admin-ajax.php') !== false && isset($_REQUEST['action']) && $_REQUEST['action'] === 'heartbeat') {
            return false;
        }
        if ($s['scope'] === 'everything') {
            return true;
        }
        $signed_in = function_exists('is_user_logged_in') && is_user_logged_in();
        if (strpos($path, 'wp-login.php') !== false || strpos($path, 'xmlrpc.php') !== false) {
            return true;
        }
        if (strpos($path, '/wp-admin') !== false) {
            return !$signed_in;
        }
        $rest = strpos($path, '/wp-json/') !== false || isset($_GET['rest_route']);
        if ($rest) {
            return !$signed_in || $method !== 'GET';
        }
        return $method !== 'GET' && $method !== 'HEAD' && !$signed_in;
    }

    private static function ip_in_range($ip, $cidr)
    {
        list($subnet, $bits) = explode('/', $cidr);
        $ip_bin = @inet_pton($ip);
        $net_bin = @inet_pton($subnet);
        if ($ip_bin === false || $net_bin === false || strlen($ip_bin) !== strlen($net_bin)) {
            return false;
        }
        $bits = (int) $bits;
        $bytes = intdiv($bits, 8);
        if (substr($ip_bin, 0, $bytes) !== substr($net_bin, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = chr((0xff << (8 - $rest)) & 0xff);
        return (($ip_bin[$bytes] & $mask) === ($net_bin[$bytes] & $mask));
    }

    public static function from_cloudflare($remote)
    {
        foreach (self::CLOUDFLARE_RANGES as $cidr) {
            if (self::ip_in_range($remote, $cidr)) {
                return true;
            }
        }
        return false;
    }

    public static function client_ip($s)
    {
        $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        $cf = isset($_SERVER['HTTP_CF_CONNECTING_IP']) ? trim((string) $_SERVER['HTTP_CF_CONNECTING_IP']) : '';
        $xff = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? (string) $_SERVER['HTTP_X_FORWARDED_FOR'] : '';
        $valid = function ($ip) {
            return $ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) !== false;
        };
        if ($s['ip'] === 'cloudflare' && $valid($cf)) {
            return $cf;
        }
        if ($s['ip'] === 'forwarded' && $xff !== '') {
            // The right-most entry was added by the proxy in front of this server.
            $parts = array_map('trim', explode(',', $xff));
            $last = end($parts);
            if ($valid($last)) {
                return $last;
            }
        }
        if ($s['ip'] === 'auto' && $valid($cf) && $valid($remote) && self::from_cloudflare($remote)) {
            return $cf;
        }
        return $remote;
    }

    private static function form_sample()
    {
        if (empty($_POST) || !is_array($_POST)) {
            return '';
        }
        $clean = array();
        foreach (wp_unslash($_POST) as $k => $v) {
            $clean[$k] = preg_match(self::SECRET_FIELDS, (string) $k) ? '[redacted]' : $v;
        }
        return substr(http_build_query($clean), 0, 16384);
    }

    private static function headers_sample()
    {
        $out = array();
        foreach (array('HTTP_ACCEPT' => 'accept', 'HTTP_ACCEPT_LANGUAGE' => 'accept-language', 'HTTP_REFERER' => 'referer', 'HTTP_SEC_FETCH_SITE' => 'sec-fetch-site', 'HTTP_ORIGIN' => 'origin') as $server => $name) {
            if (isset($_SERVER[$server])) {
                $out[$name] = substr((string) $_SERVER[$server], 0, 1000);
            }
        }
        // A mobile app's device report (X-Shield-Device), for device posture rules.
        if (isset($_SERVER['HTTP_X_SHIELD_DEVICE'])) {
            $out['x-shield-device'] = substr((string) $_SERVER['HTTP_X_SHIELD_DEVICE'], 0, 16384);
        }
        return $out;
    }

    public static function request_payload($s)
    {
        $payload = array(
            'screening_key' => $s['key'],
            'source_ip' => self::client_ip($s),
            'method' => self::method(),
            'path' => self::path(),
            'user_agent' => isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 500) : '',
            'country' => isset($_SERVER['HTTP_CF_IPCOUNTRY']) ? substr((string) $_SERVER['HTTP_CF_IPCOUNTRY'], 0, 80) : '',
            'headers' => self::headers_sample(),
        );
        if ($payload['method'] !== 'GET' && $payload['method'] !== 'HEAD') {
            $payload['body_size'] = isset($_SERVER['CONTENT_LENGTH']) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;
            $payload['content_type'] = isset($_SERVER['CONTENT_TYPE']) ? substr((string) $_SERVER['CONTENT_TYPE'], 0, 100) : '';
            $sample = self::form_sample();
            if ($sample !== '') {
                $payload['body_sample'] = $sample;
            }
        }
        return $payload;
    }

    private static function is_login_path()
    {
        $path = strtolower(self::path());
        return strpos($path, 'wp-login.php') !== false || strpos($path, 'xmlrpc.php') !== false;
    }

    public static function call_shield($s, $payload)
    {
        $res = wp_remote_post($s['url'], array(
            'timeout' => 1.5,
            'redirection' => 0,
            'headers' => array('Content-Type' => 'application/json', 'User-Agent' => 'SwarmTechShield-WordPress/' . SWARMTECH_SHIELD_VERSION),
            'body' => wp_json_encode($payload),
        ));
        if (is_wp_error($res)) {
            return array('ok' => false, 'error' => $res->get_error_message());
        }
        $code = (int) wp_remote_retrieve_response_code($res);
        $data = json_decode((string) wp_remote_retrieve_body($res), true);
        if (!is_array($data)) {
            return array('ok' => false, 'error' => 'HTTP ' . $code);
        }
        return array('ok' => isset($data['verdict']), 'status' => $code, 'data' => $data, 'error' => isset($data['error']) ? (string) $data['error'] : '');
    }

    public static function screen()
    {
        $s = self::settings();
        if ($s['key'] === '' || !self::should_screen($s)) {
            return;
        }
        $payload = self::request_payload($s);

        // A visitor Shield just blocked or throttled on this page gets the same answer for
        // a minute without another call. Allowed answers are never cached.
        $cache_key = 'sts_v_' . md5($payload['source_ip'] . '|' . $payload['method'] . '|' . (string) wp_parse_url($payload['path'], PHP_URL_PATH));
        $cached = get_transient($cache_key);
        if (is_array($cached) && !self::is_setup_check()) {
            self::respond($cached['verdict'], $cached['reason']);
        }

        $r = self::call_shield($s, $payload);
        if (!$r['ok']) {
            // Shield couldn't be reached or refused the key: fail open, unless the owner
            // chose to keep logins closed while Shield is away.
            if ($s['fail'] === 'closed_login' && self::is_login_path() && empty($r['status'])) {
                self::respond('unavailable', 'Sign-in is paused for a moment. Please try again shortly.');
            }
            return;
        }
        $verdict = (string) $r['data']['verdict'];
        $reason = isset($r['data']['reason']) ? (string) $r['data']['reason'] : '';
        if (!empty($r['data']['dry_run'])) {
            return;
        }
        if ($verdict === 'blocked' || $verdict === 'throttled') {
            if (empty($r['data']['degraded'])) {
                set_transient($cache_key, array('verdict' => $verdict, 'reason' => $reason), 60);
            }
            self::respond($verdict, $reason);
        }
    }

    private static function respond($verdict, $reason)
    {
        $status = $verdict === 'throttled' ? 429 : ($verdict === 'unavailable' ? 503 : 403);
        status_header($status);
        nocache_headers();
        if ($status !== 403) {
            header('Retry-After: 60');
        }
        header('Content-Type: text/html; charset=utf-8');
        $title = $status === 429 ? 'Too many requests' : ($status === 503 ? 'Please try again shortly' : 'Access denied');
        $text = $status === 429 ? 'You are sending requests too quickly. Please wait a minute and try again.'
            : ($status === 503 ? $reason : 'This request was blocked by the site\'s security service. If you think this is a mistake, contact the site owner.');
        echo '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html($title) . '</title>'
            . '<div style="font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222"><h1 style="font-size:1.4rem">' . esc_html($title) . '</h1><p>' . esc_html($text) . '</p>'
            . '<p style="color:#777;font-size:.85rem">Protected by SwarmTech Shield</p></div>';
        exit;
    }

    // ---------------------------------------------------------------- admin

    public static function menu()
    {
        add_options_page('SwarmTech Shield', 'SwarmTech Shield', 'manage_options', self::PAGE, array(__CLASS__, 'page'));
    }

    public static function action_links($links)
    {
        array_unshift($links, '<a href="' . esc_url(admin_url('options-general.php?page=' . self::PAGE)) . '">' . esc_html__('Settings', 'swarmtech-shield') . '</a>');
        return $links;
    }

    public static function register_settings()
    {
        register_setting(self::PAGE, self::OPTION, array('sanitize_callback' => array(__CLASS__, 'sanitize')));
    }

    public static function sanitize($in)
    {
        $old = wp_parse_args((array) get_option(self::OPTION, array()), self::defaults());
        $in = is_array($in) ? $in : array();
        $key = isset($in['key']) ? trim(sanitize_text_field($in['key'])) : '';
        $out = $old;
        if ($key !== '') {
            if (strpos($key, 'sts_conn_') === 0 || strpos($key, 'sts_') !== 0) {
                add_settings_error(self::OPTION, 'key', __('That isn\'t a screening key. Screening keys start with sts_ (not sts_conn_). Copy it again from SwarmTech Shield.', 'swarmtech-shield'));
            } else {
                $out['key'] = $key;
            }
        }
        if (!empty($in['forget_key'])) {
            $out['key'] = '';
        }
        $out['scope'] = (isset($in['scope']) && $in['scope'] === 'everything') ? 'everything' : 'sensitive';
        $out['fail'] = (isset($in['fail']) && $in['fail'] === 'closed_login') ? 'closed_login' : 'open';
        $out['ip'] = (isset($in['ip']) && in_array($in['ip'], array('auto', 'remote', 'cloudflare', 'forwarded'), true)) ? $in['ip'] : 'auto';
        $url = isset($in['url']) ? esc_url_raw(trim($in['url']), array('https')) : '';
        $out['url'] = $url !== '' ? $url : SWARMTECH_SHIELD_DEFAULT_URL;
        return $out;
    }

    public static function notice()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        if ($screen && $screen->id === 'settings_page_' . self::PAGE) {
            return;
        }
        $s = self::settings();
        if ($s['key'] === '') {
            echo '<div class="notice notice-warning"><p>' . wp_kses_post(sprintf(
                /* translators: %s: settings link */
                __('SwarmTech Shield isn\'t protecting your site yet. <a href="%s">Paste your screening key</a> to switch it on.', 'swarmtech-shield'),
                esc_url(admin_url('options-general.php?page=' . self::PAGE))
            )) . '</p></div>';
        }
    }

    private static function test_connection($s)
    {
        $payload = self::request_payload($s);
        $payload['method'] = 'GET';
        $payload['path'] = '/shield-setup-check';
        $payload['user_agent'] = 'shield-setup-check';
        $payload['source_ip'] = '203.0.113.10';
        unset($payload['body_sample'], $payload['body_size'], $payload['content_type']);
        $r = self::call_shield($s, $payload);
        if ($r['ok']) {
            return array('success', __('Connected. SwarmTech Shield answered, and this check shows in your Shield console as a visit.', 'swarmtech-shield'));
        }
        if (isset($r['status']) && (int) $r['status'] === 401) {
            return array('error', __('Shield didn\'t accept this key. Copy the screening key again from SwarmTech Shield and save it here.', 'swarmtech-shield'));
        }
        if (isset($r['status']) && (int) $r['status'] === 403) {
            return array('error', __('Shield refused calls from this server. In Shield, check the app\'s allowed callers setting.', 'swarmtech-shield'));
        }
        /* translators: %s: error */
        return array('error', sprintf(__('This server couldn\'t reach SwarmTech Shield (%s). Your host may block outgoing connections; ask them to allow swarmtechshield.com.', 'swarmtech-shield'), $r['error']));
    }

    public static function page()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $s = self::settings();
        $from_config = defined('SWARMTECH_SHIELD_SCREENING_KEY') && SWARMTECH_SHIELD_SCREENING_KEY;
        $test = null;
        if (isset($_POST['swarmtech_shield_test']) && check_admin_referer('swarmtech_shield_test')) {
            $test = $s['key'] === '' ? array('error', __('Save your screening key first.', 'swarmtech-shield')) : self::test_connection($s);
        }
        $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        $behind_cf = $remote !== '' && self::from_cloudflare($remote);
        $name = self::OPTION;
        ?>
        <div class="wrap">
            <h1>SwarmTech Shield</h1>
            <?php settings_errors(self::OPTION); ?>
            <?php if ($test) : ?>
                <div class="notice notice-<?php echo esc_attr($test[0]); ?>"><p><?php echo esc_html($test[1]); ?></p></div>
            <?php endif; ?>
            <p><?php echo $s['key'] !== ''
                ? '<strong style="color:#008a20">' . esc_html__('On: Shield is screening this site.', 'swarmtech-shield') . '</strong>'
                : '<strong style="color:#b32d2e">' . esc_html__('Off: paste your screening key below.', 'swarmtech-shield') . '</strong>'; ?></p>
            <form method="post" action="options.php">
                <?php settings_fields(self::PAGE); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row"><label for="sts-key"><?php esc_html_e('Screening key', 'swarmtech-shield'); ?></label></th>
                        <td>
                            <?php if ($from_config) : ?>
                                <p><?php esc_html_e('Set in wp-config.php (SWARMTECH_SHIELD_SCREENING_KEY).', 'swarmtech-shield'); ?></p>
                            <?php else : ?>
                                <input id="sts-key" type="password" class="regular-text code" name="<?php echo esc_attr($name); ?>[key]" value="" autocomplete="off"
                                    placeholder="<?php echo $s['key'] !== '' ? esc_attr(substr($s['key'], 0, 8) . '… ' . __('(saved; paste a new one to replace it)', 'swarmtech-shield')) : 'sts_…'; ?>" />
                                <p class="description"><?php esc_html_e('From SwarmTech Shield: Shield my site, then Install the SwarmTech Shield plugin. It starts with sts_.', 'swarmtech-shield'); ?></p>
                                <?php if ($s['key'] !== '') : ?>
                                    <label><input type="checkbox" name="<?php echo esc_attr($name); ?>[forget_key]" value="1" /> <?php esc_html_e('Remove the key (switches Shield off)', 'swarmtech-shield'); ?></label>
                                <?php endif; ?>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('What to screen', 'swarmtech-shield'); ?></th>
                        <td>
                            <label><input type="radio" name="<?php echo esc_attr($name); ?>[scope]" value="sensitive" <?php checked($s['scope'], 'sensitive'); ?> /> <?php esc_html_e('Sensitive pages (recommended): logins, the admin area, forms, comments, XML-RPC and the REST API', 'swarmtech-shield'); ?></label><br />
                            <label><input type="radio" name="<?php echo esc_attr($name); ?>[scope]" value="everything" <?php checked($s['scope'], 'everything'); ?> /> <?php esc_html_e('Every visit (uses much more of your Shield plan, and adds a little time to each page)', 'swarmtech-shield'); ?></label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('If Shield can\'t be reached', 'swarmtech-shield'); ?></th>
                        <td>
                            <label><input type="radio" name="<?php echo esc_attr($name); ?>[fail]" value="open" <?php checked($s['fail'], 'open'); ?> /> <?php esc_html_e('Keep the site open (recommended)', 'swarmtech-shield'); ?></label><br />
                            <label><input type="radio" name="<?php echo esc_attr($name); ?>[fail]" value="closed_login" <?php checked($s['fail'], 'closed_login'); ?> /> <?php esc_html_e('Pause sign-ins until Shield is back (stricter)', 'swarmtech-shield'); ?></label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="sts-ip"><?php esc_html_e('Visitor address', 'swarmtech-shield'); ?></label></th>
                        <td>
                            <select id="sts-ip" name="<?php echo esc_attr($name); ?>[ip]">
                                <option value="auto" <?php selected($s['ip'], 'auto'); ?>><?php esc_html_e('Automatic (recommended)', 'swarmtech-shield'); ?></option>
                                <option value="remote" <?php selected($s['ip'], 'remote'); ?>><?php esc_html_e('Direct connection (REMOTE_ADDR)', 'swarmtech-shield'); ?></option>
                                <option value="cloudflare" <?php selected($s['ip'], 'cloudflare'); ?>><?php esc_html_e('Cloudflare header (CF-Connecting-IP)', 'swarmtech-shield'); ?></option>
                                <option value="forwarded" <?php selected($s['ip'], 'forwarded'); ?>><?php esc_html_e('Proxy header (X-Forwarded-For, last entry)', 'swarmtech-shield'); ?></option>
                            </select>
                            <p class="description"><?php echo $behind_cf ? esc_html__('This site is behind Cloudflare; Automatic uses Cloudflare\'s visitor address.', 'swarmtech-shield') : esc_html__('Leave on Automatic unless your host tells you otherwise.', 'swarmtech-shield'); ?></p>
                        </td>
                    </tr>
                </table>
                <details>
                    <summary><?php esc_html_e('Advanced', 'swarmtech-shield'); ?></summary>
                    <p><label for="sts-url"><?php esc_html_e('Screening address', 'swarmtech-shield'); ?></label><br />
                        <input id="sts-url" type="url" class="regular-text code" name="<?php echo esc_attr($name); ?>[url]" value="<?php echo esc_attr($s['url']); ?>" /></p>
                </details>
                <?php submit_button(__('Save', 'swarmtech-shield')); ?>
            </form>
            <form method="post">
                <?php wp_nonce_field('swarmtech_shield_test'); ?>
                <p><button type="submit" name="swarmtech_shield_test" value="1" class="button"><?php esc_html_e('Test the connection', 'swarmtech-shield'); ?></button></p>
            </form>
        </div>
        <?php
    }
}

SwarmTech_Shield::init();
