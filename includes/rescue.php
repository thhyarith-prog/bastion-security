<?php
/**
 * Safety net for the quarantine: when PHP dies because a quarantined file turns out to be needed,
 * the file is put back at once. Loaded by the firewall's mu-plugin, so it also works when another
 * plugin crashes before Bastion itself is loaded, and by the plugin as a fallback.
 *
 * @package Bastion_Security
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'BASTION_RESCUE' ) ) { // Not function_exists(): PHP declares the function below before this line runs.
	return;
}
define( 'BASTION_RESCUE', true );

/** @return bool True when a file was put back. */
function bastion_rescue( $error ) {
	if ( ! is_array( $error ) || ! in_array( isset( $error['type'] ) ? (int) $error['type'] : 0, array( E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR ), true ) ) {
		return false;
	}
	try {
		foreach ( array( 'Settings', 'DB', 'Events', 'Firewall', 'Scanner' ) as $class ) {
			if ( ! class_exists( 'Bastion_' . $class, false ) ) {
				require_once __DIR__ . '/class-bastion-' . strtolower( $class ) . '.php';
			}
		}
		return Bastion_Scanner::rescue_from_error( $error );
	} catch ( Throwable $e ) {
		return false;
	}
}

// Runs inside WordPress's fatal-error handler, just before the error page.
add_filter(
	'wp_php_error_message',
	function ( $message, $error ) {
		if ( bastion_rescue( $error ) ) {
			$message .= '<p>' . esc_html__( 'Bastion Security has put back a file it had quarantined, because the site needs it. Reload this page.', 'bastion-security' ) . '</p>';
		}
		return $message;
	},
	1,
	2
);

// Fallback when the WordPress fatal-error handler is turned off.
register_shutdown_function(
	function () {
		bastion_rescue( error_get_last() );
	}
);
