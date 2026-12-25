<?php
/**
 * WordPress's XML-RPC server without system.multicall, which lets a bot try hundreds of
 * passwords in one request. Used unless XML-RPC is set to "Allowed".
 *
 * @package Bastion_Security
 */

defined( 'ABSPATH' ) || exit;

class Bastion_XMLRPC_Server extends wp_xmlrpc_server {

	public function multiCall( $methodcalls ) { // phpcs:ignore WordPress.NamingConventions.ValidFunctionName -- overrides IXR_Server.
		return new IXR_Error( -32601, 'system.multicall is disabled on this site.' );
	}
}
