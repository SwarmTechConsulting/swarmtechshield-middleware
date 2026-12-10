<?php
// Removes the plugin's settings (including the screening key) when it's deleted.
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}
delete_option('swarmtech_shield');
