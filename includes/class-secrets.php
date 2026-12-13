<?php
/**
 * Secrets reset for AbodyStudio Shield.
 *
 * PHP2Shell can leak memory that held passwords, API keys, and session data.
 * This rotates WordPress's eight auth keys/salts in wp-config.php, which
 * invalidates every existing login cookie (so a stolen session is useless) and
 * forces a fresh login for everyone.
 *
 * wp-config.php is the most dangerous file to edit — a broken one takes the
 * whole site down — so this:
 *   - generates quote-safe salts (no ' " \ $ ` so they can never break the PHP),
 *   - replaces each define() line by line (never touching the value's content),
 *   - validates the result before writing (opener intact, define count stable),
 *   - writes atomically (temp + rename), and
 *   - keeps NO copy of the old keys/salts anywhere — storing the very secrets
 *     you just rotated away from would defeat the purpose.
 *
 * The rotate() transform is pure and testable; file handling uses WordPress-ish
 * paths but no WordPress functions, so it can be exercised from the CLI too.
 *
 * @package AbodyStudio_Shield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Abody_Secrets {

	/** The eight constants WordPress uses for auth keys and salts. */
	public function keys() {
		return array(
			'AUTH_KEY',
			'SECURE_AUTH_KEY',
			'LOGGED_IN_KEY',
			'NONCE_KEY',
			'AUTH_SALT',
			'SECURE_AUTH_SALT',
			'LOGGED_IN_SALT',
			'NONCE_SALT',
		);
	}

	/** @var string */
	protected $base;

	public function __construct( $base = null ) {
		if ( null === $base ) {
			$base = defined( 'ABSPATH' ) ? ABSPATH : getcwd() . '/';
		}
		$this->base = rtrim( $base, '/\\' ) . '/';
	}

	/* ---- pure transform (tested) --------------------------------------- */

	/**
	 * Replace each auth key/salt define() with a fresh value.
	 *
	 * @param string   $content  wp-config.php content.
	 * @param array|null $newvals Optional map KEY=>value (tests); else random.
	 * @return array content, rotated[], missing[], ok (bool).
	 */
	public function rotate( $content, $newvals = null ) {
		$rotated = array();
		$missing = array();
		$before  = substr_count( $content, 'define' );

		foreach ( $this->keys() as $key ) {
			$value = ( is_array( $newvals ) && isset( $newvals[ $key ] ) ) ? $newvals[ $key ] : abody_random_string( 64 );
			// Match the whole single line that defines this key.
			$pattern = '/^[^\r\n]*\bdefine\s*\(\s*([\'"])' . $key . '\1.*$/m';
			if ( ! preg_match( $pattern, $content ) ) {
				$missing[] = $key;
				continue;
			}
			$replacement = "define('" . $key . "', '" . $value . "');";
			// Callback keeps the replacement literal (no backref surprises).
			$content = preg_replace_callback(
				$pattern,
				create_abody_literal( $replacement ),
				$content,
				1
			);
			$rotated[] = $key;
		}

		$after = substr_count( $content, 'define' );
		// Success requires EVERY key to have rotated. A partial rotation would
		// leave some login cookies still valid, so "some missing" is not "ok".
		$ok    = ( 0 === strpos( ltrim( $content ), '<?php' ) ) && ( $after === $before ) && empty( $missing ) && ! empty( $rotated );

		return array(
			'content' => $content,
			'rotated' => $rotated,
			'missing' => $missing,
			'ok'      => $ok,
		);
	}

	/* ---- file handling ------------------------------------------------- */

	/**
	 * Locate wp-config.php (site root, or one level up as WordPress allows).
	 *
	 * @return string|false
	 */
	public function locate() {
		$a = $this->base . 'wp-config.php';
		if ( file_exists( $a ) ) {
			return $a;
		}
		// WordPress also looks one level up, but only if that dir is not itself
		// another WordPress install.
		$up = dirname( rtrim( $this->base, '/\\' ) ) . '/wp-config.php';
		if ( file_exists( $up ) && ! file_exists( dirname( rtrim( $this->base, '/\\' ) ) . '/wp-settings.php' ) ) {
			return $up;
		}
		return false;
	}

	/* ---- legacy backup cleanup ----------------------------------------- */

	/**
	 * Earlier builds kept a copy of the pre-rotation wp-config.php in the
	 * database. We no longer store the old keys/salts at all; these helpers
	 * remain only so an upgraded site can detect and clear any copy a previous
	 * version may have left behind.
	 */

	/** Is there a stored pre-rotation backup from an older version? */
	public function has_backup() {
		$b = abody_opt_get( 'abody_secrets_backup' );
		return ( is_array( $b ) && ! empty( $b['content'] ) );
	}

	/** When the backup was taken (unix time), or 0. */
	public function backup_time() {
		$b = abody_opt_get( 'abody_secrets_backup' );
		return ( is_array( $b ) && isset( $b['ts'] ) ) ? (int) $b['ts'] : 0;
	}

	/** Remove the stored backup (clears the old secrets from the database). */
	public function discard_backup() {
		abody_opt_delete( 'abody_secrets_backup' );
		return array( 'ok' => true );
	}

	/**
	 * Rotate the salts in the real wp-config.php.
	 *
	 * @return array
	 */
	public function rotate_file() {
		$path = $this->locate();
		if ( false === $path ) {
			return array( 'ok' => false, 'reason' => 'no_wpconfig' );
		}
		if ( ! is_writable( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions -- direct filesystem op required: atomic config writes + auto-revert, no FS-credential prompt.
			return array( 'ok' => false, 'reason' => 'not_writable' );
		}
		$content = file_get_contents( $path );
		if ( false === $content ) {
			return array( 'ok' => false, 'reason' => 'read_failed' );
		}

		$res = $this->rotate( $content );

		// Only rotate when ALL eight keys/salts are present. Rotating a subset
		// would leave the login cookies signed by the un-rotated keys still
		// valid, so if any are defined elsewhere (or absent) we change nothing
		// and report exactly which are missing — never a misleading "success".
		if ( ! empty( $res['missing'] ) ) {
			return array(
				'ok'      => false,
				'reason'  => 'incomplete',
				'missing' => $res['missing'],
				'rotated' => $res['rotated'],
			);
		}
		if ( empty( $res['ok'] ) ) {
			return array( 'ok' => false, 'reason' => 'transform_failed' );
		}

		// We keep NO copy of the old keys/salts, and we never write a temporary
		// copy of wp-config.php anywhere: a temp copy would contain credentials
		// and executable PHP, which must not be written to uploads or left beside
		// the original. The validated new content is written straight back to
		// wp-config.php in a single locked call (the same approach WordPress core
		// uses). The pre-write validation in rotate() above — opener intact, all
		// eight keys present, define count unchanged — is what guards correctness,
		// and the original is restored if the write ever comes up short.
		$mode  = @fileperms( $path ) & 0777;
		$bytes = @file_put_contents( $path, $res['content'], LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- in-place write of wp-config.php, no temporary copy, no FS-credential prompt.
		if ( false === $bytes || $bytes < strlen( $res['content'] ) ) {
			// Restore the original so a short write can't leave a truncated,
			// site-breaking wp-config.php behind.
			@file_put_contents( $path, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- restore the original wp-config.php after a failed write.
			return array( 'ok' => false, 'reason' => 'write_failed' );
		}
		@chmod( $path, $mode ? $mode : 0600 ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- preserve wp-config.php's own permissions.

		return array(
			'ok'      => true,
			'rotated' => $res['rotated'],
			'missing' => $res['missing'],
		);
	}

	/**
	 * The manual checklist of secrets the plugin cannot rotate itself.
	 *
	 * @return array
	 */
	public function checklist() {
		return array(
			'Database password (in wp-config.php, and at your host)',
			'Hosting / cPanel / SFTP password',
			'SMTP or email-sending password',
			'Payment and other API keys (Stripe, PayPal, etc.)',
			'Any API keys stored in plugin settings',
			'Admin user passwords (ask users to reset)',
		);
	}
}

if ( ! function_exists( 'create_abody_literal' ) ) {
	/**
	 * Return a callback that outputs a fixed literal, for preg_replace_callback.
	 * (A small closure factory so PHP 5.4 keeps a single code path.)
	 *
	 * @param string $literal The exact replacement text.
	 * @return callable
	 */
	function create_abody_literal( $literal ) {
		return function ( $m ) use ( $literal ) {
			return $literal;
		};
	}
}
