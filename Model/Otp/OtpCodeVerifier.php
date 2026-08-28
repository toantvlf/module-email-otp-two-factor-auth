<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp;

/**
 * Pure, Magento-independent OTP hashing/expiry/attempt-limit logic — deliberately has zero
 * framework dependency so it can be unit-tested directly (see
 * tests/Unit/Model/Otp/OtpCodeVerifierTest.php) without bootstrapping Magento.
 *
 * All time-based decisions take "now" as an explicit parameter rather than calling time()
 * internally, specifically so tests can assert exact boundary behavior (e.g. "exactly at
 * expiry" / "exactly at the attempt cap") without any clock flakiness.
 *
 * SECURITY: verify() is the single choke point that decides whether a submitted code is
 * accepted. It fails closed on every branch except the one exact-match branch at the bottom —
 * locked, expired, and mismatched codes all return a non-VALID outcome. The caller
 * (Model\Otp\OtpCodeManager::verifyAndConsume()) must never treat anything other than
 * OtpVerificationOutcome::VALID as success.
 */
final class OtpCodeVerifier
{
    /**
     * Once a stored code has accumulated this many failed attempts, it is treated as locked
     * (fail closed) and can no longer be verified — the admin must request a new code instead
     * of being allowed to keep guessing against the same one.
     */
    public const MAX_ATTEMPTS = 5;

    /**
     * Number of random bytes used for each per-code salt, hex-encoded (so the stored "salt"
     * column is twice this many characters — see etc/db_schema.xml's salt varchar(32)).
     */
    private const SALT_BYTES = 16;

    /**
     * Generate a fresh random salt for a newly issued code. Pure PHP stdlib only (random_bytes)
     * — no Magento EncryptorInterface dependency, so this class stays framework-free.
     */
    public function generateSalt(): string
    {
        return bin2hex(random_bytes(self::SALT_BYTES));
    }

    /**
     * Hash a plaintext code with its salt. The stored code_hash column holds exactly this value
     * — the raw code itself is never persisted anywhere.
     */
    public function hash(string $code, string $salt): string
    {
        return hash('sha256', $code . $salt);
    }

    /**
     * Verify a submitted code against the stored hash/salt/expiry/attempt-count for one OTP
     * record, all as plain scalars.
     *
     * @param string $submittedCode      Raw code the admin typed in (e.g. from tfa_code POST param).
     * @param string $storedHash         hash() value from when the code was issued.
     * @param string $storedSalt         salt() value from when the code was issued.
     * @param int    $expiresAtTimestamp Unix timestamp the code stops being valid at.
     * @param int    $attempts           Failed attempts already recorded against this code.
     * @param int    $nowTimestamp       Unix timestamp to evaluate expiry/locking against.
     * @return string One of the OtpVerificationOutcome::* constants.
     */
    public function verify(
        string $submittedCode,
        string $storedHash,
        string $storedSalt,
        int $expiresAtTimestamp,
        int $attempts,
        int $nowTimestamp
    ): string {
        // Checked before expiry deliberately: a code that is BOTH locked and expired should
        // still report LOCKED, since "too many wrong guesses" is the more specific/actionable
        // reason for the caller (Model\Otp\OtpCodeManager) to avoid incrementing attempts again
        // on an already-locked row.
        if ($attempts >= self::MAX_ATTEMPTS) {
            return OtpVerificationOutcome::LOCKED;
        }

        // Boundary choice: "now equal to expiry" is treated as already expired (>=, not >) —
        // fail closed at the exact boundary rather than allowing a last-instant race.
        if ($nowTimestamp >= $expiresAtTimestamp) {
            return OtpVerificationOutcome::EXPIRED;
        }

        $computedHash = $this->hash($submittedCode, $storedSalt);

        // hash_equals() is timing-safe — a plain === / == comparison here would leak how many
        // leading bytes matched via response-time differences.
        if (hash_equals($storedHash, $computedHash)) {
            return OtpVerificationOutcome::VALID;
        }

        return OtpVerificationOutcome::MISMATCH;
    }
}
