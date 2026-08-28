<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp;

use Magento\Framework\App\ResourceConnection;
use Psr\Log\LoggerInterface;

/**
 * Thin Magento-aware wrapper around the tvt_email_otp_code table (see etc/db_schema.xml) — all
 * of the actual hashing/expiry/attempt-limit decision logic lives in the framework-independent
 * OtpCodeVerifier; this class only does DB reads/writes and time/​ID plumbing. Mirrors this
 * repo's established "plain ResourceConnection, no AbstractModel/Collection stack" pattern for
 * simple single-row-per-key tables (see module-ai-copilot's ChatSessionStore,
 * module-topbar's StoreTargetStore) — there is no admin grid over this table, so the full
 * Model/ResourceModel/Collection stack would be pure ceremony.
 *
 * FAIL-CLOSED on DB errors: hasActiveCode() / verifyAndConsume() / issueNewCodeIfAllowed() all
 * return false/deny/null on any DB error. hasActiveCode() and verifyAndConsume() sit directly on
 * the authentication boundary, so "we couldn't read the database" must never be treated as "the
 * code is valid." issueNewCodeIfAllowed() only gates the anti-spam resend cooldown, not
 * authentication, but a failed transaction still means no code was actually issued — returning
 * null (→ the caller's THROTTLED-equivalent outcome) is simply the true state, not a policy
 * choice.
 *
 * CONCURRENCY: both mutating operations are written to be race-free under concurrent requests
 * for the same user (flagged explicitly per this module's security review):
 *  - verifyAndConsume() decides single-use via the DELETE itself, not the earlier SELECT — the
 *    row is only actually consumed by whichever concurrent request's DELETE affects a row; a
 *    second request racing against the same code affects zero rows and fails closed even though
 *    its own hash comparison also said VALID.
 *  - issueNewCodeIfAllowed() locks the existing row (if any) via SELECT ... FOR UPDATE inside a
 *    transaction, so a concurrent request blocks until the first commits and re-checks the
 *    now-updated last_resend_at, instead of both racing past a stale throttle read.
 */
class OtpCodeManager
{
    private const TABLE = 'tvt_email_otp_code';

    /** Codes are valid for 10 minutes from issuance. */
    private const CODE_LIFETIME_SECONDS = 600;

    /** Minimum gap between two emails being sent to the same admin (anti mail-bomb throttle). */
    private const RESEND_THROTTLE_SECONDS = 30;

    public function __construct(
        private readonly ResourceConnection $resourceConnection,
        private readonly OtpCodeVerifier $verifier,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * True if a still-usable (not expired, not locked out) code already exists for this user —
     * used by the Auth page to decide whether to skip sending a fresh email on every
     * refresh/back-navigation.
     */
    public function hasActiveCode(int $userId): bool
    {
        $row = $this->loadRow($userId);
        if ($row === null) {
            // Fail closed: treat a DB error the same as "no code exists" so the caller falls
            // through to issuing a new one rather than silently trusting a stale/unknown state.
            return false;
        }

        $expiresAt = $this->parseTimestamp($row['expires_at']);
        $attempts = (int) $row['attempts'];

        return $expiresAt !== null
            && time() < $expiresAt
            && $attempts < OtpCodeVerifier::MAX_ATTEMPTS;
    }

    /**
     * Atomically check the 30-second resend throttle and, if it has elapsed, generate a
     * brand-new 6-digit code, persist its hash (never the raw code), reset the attempt counter,
     * and record "last_resend_at" as now — overwriting whatever code was previously on file for
     * this user (single active code per user, single-use). Deliberately used to gate BOTH the
     * "resend" button AND the Auth page's own auto-generate-if-missing path (see
     * Model\Provider\Engine\EmailOtp) — otherwise an admin could bypass the resend cooldown just
     * by repeatedly reloading the Auth page while locked out / expired, which would defeat the
     * whole point of the cooldown.
     *
     * The throttle check and the write happen inside one transaction with the existing row (if
     * any) locked via SELECT ... FOR UPDATE, so two concurrent calls for the same user cannot
     * both observe "not throttled" and both issue/email a code — the second blocks until the
     * first commits, then re-checks the now-current last_resend_at.
     *
     * Caller (Model\Provider\Engine\EmailOtp) is responsible for actually emailing the returned
     * plaintext code — this class never sends mail itself.
     *
     * @return string|null The plaintext 6-digit code to email, or null if throttled (or a DB
     *                      error prevented issuance — see class docblock).
     */
    public function issueNewCodeIfAllowed(int $userId): ?string
    {
        $connection = $this->resourceConnection->getConnection();

        try {
            $connection->beginTransaction();

            $row = $connection->fetchRow(
                $connection->select()
                    ->from($this->resourceConnection->getTableName(self::TABLE))
                    ->where('user_id = ?', $userId)
                    ->forUpdate(true)
            );

            if ($row !== false && $row['last_resend_at'] !== null) {
                $lastResendAt = $this->parseTimestamp($row['last_resend_at']);
                if ($lastResendAt !== null && (time() - $lastResendAt) < self::RESEND_THROTTLE_SECONDS) {
                    $connection->commit();
                    return null;
                }
            }

            $code = $this->generateSixDigitCode();
            $salt = $this->verifier->generateSalt();
            $hash = $this->verifier->hash($code, $salt);
            $now = time();

            $connection->insertOnDuplicate(
                $this->resourceConnection->getTableName(self::TABLE),
                [
                    'user_id' => $userId,
                    'code_hash' => $hash,
                    'salt' => $salt,
                    'expires_at' => $this->formatTimestamp($now + self::CODE_LIFETIME_SECONDS),
                    'attempts' => 0,
                    'last_resend_at' => $this->formatTimestamp($now),
                ],
                ['code_hash', 'salt', 'expires_at', 'attempts', 'last_resend_at']
            );

            $connection->commit();

            return $code;
        } catch (\Throwable $e) {
            $connection->rollBack();
            $this->logger->error(
                'TVTCommerce_EmailOtpTwoFactorAuth: failed to atomically issue OTP code',
                ['message' => $e->getMessage(), 'userId' => $userId]
            );
            return null;
        }
    }

    /**
     * Verify a submitted code and, on success, invalidate it (single-use). Fails closed on
     * every path: no row on file, a DB error, an expired code, a locked-out code, and a
     * mismatched code all return false.
     */
    public function verifyAndConsume(int $userId, string $submittedCode): bool
    {
        $row = $this->loadRow($userId);
        if ($row === null) {
            // No OTP on file for this user (or a DB read error) — fail closed.
            return false;
        }

        $expiresAt = $this->parseTimestamp($row['expires_at']);
        if ($expiresAt === null) {
            // Unparseable stored timestamp — treat as fail closed rather than guessing.
            return false;
        }

        $outcome = $this->verifier->verify(
            $submittedCode,
            (string) $row['code_hash'],
            (string) $row['salt'],
            $expiresAt,
            (int) $row['attempts'],
            time()
        );

        if ($outcome === OtpVerificationOutcome::VALID) {
            // Single-use, race-free: the DELETE — not the SELECT/verify() above — is what
            // actually decides who gets to use this code. It's scoped to this exact row
            // (user_id + code_hash + salt), so a concurrent request that already deleted it
            // affects zero rows here and must fail closed, even though its own verify() call
            // also independently returned VALID against the same now-stale data it read.
            return $this->consumeRow($userId, (string) $row['code_hash'], (string) $row['salt']);
        }

        if ($outcome === OtpVerificationOutcome::MISMATCH) {
            $this->incrementAttempts($userId);
        }

        // EXPIRED / LOCKED / MISMATCH all deny access.
        return false;
    }

    /**
     * @return array{user_id: int, code_hash: string, salt: string, expires_at: string,
     *               attempts: int|string, last_resend_at: string|null}|null
     */
    private function loadRow(int $userId): ?array
    {
        try {
            $connection = $this->resourceConnection->getConnection();
            $row = $connection->fetchRow(
                $connection->select()
                    ->from($this->resourceConnection->getTableName(self::TABLE))
                    ->where('user_id = ?', $userId)
            );

            return $row !== false ? $row : null;
        } catch (\Throwable $e) {
            $this->logger->error(
                'TVTCommerce_EmailOtpTwoFactorAuth: failed to load OTP row',
                ['message' => $e->getMessage(), 'userId' => $userId]
            );
            return null;
        }
    }

    /**
     * Deletes the row identified by user_id + code_hash + salt and returns whether THIS call
     * was the one that actually removed it — the atomic single-use gate for verifyAndConsume().
     * A DB error here fails closed (returns false), unlike the old delete-only helper this
     * replaces: a failure to confirm consumption must not still grant access.
     */
    private function consumeRow(int $userId, string $codeHash, string $salt): bool
    {
        try {
            $connection = $this->resourceConnection->getConnection();
            $affectedRows = $connection->delete(
                $this->resourceConnection->getTableName(self::TABLE),
                [
                    'user_id = ?' => $userId,
                    'code_hash = ?' => $codeHash,
                    'salt = ?' => $salt,
                ]
            );

            return $affectedRows > 0;
        } catch (\Throwable $e) {
            $this->logger->error(
                'TVTCommerce_EmailOtpTwoFactorAuth: failed to atomically consume OTP row',
                ['message' => $e->getMessage(), 'userId' => $userId]
            );
            return false;
        }
    }

    private function incrementAttempts(int $userId): void
    {
        try {
            $connection = $this->resourceConnection->getConnection();
            $connection->update(
                $this->resourceConnection->getTableName(self::TABLE),
                ['attempts' => new \Zend_Db_Expr('attempts + 1')],
                ['user_id = ?' => $userId]
            );
        } catch (\Throwable $e) {
            // Non-fatal for THIS request (verifyAndConsume() already returns false for a
            // mismatch regardless of whether the counter persists), but a persistent DB failure
            // here means the attempt counter could fall behind — logged for visibility.
            $this->logger->error(
                'TVTCommerce_EmailOtpTwoFactorAuth: failed to increment OTP attempt counter',
                ['message' => $e->getMessage(), 'userId' => $userId]
            );
        }
    }

    private function generateSixDigitCode(): string
    {
        return (string) random_int(100000, 999999);
    }

    private function parseTimestamp(?string $value): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }

        $timestamp = strtotime($value);
        return $timestamp !== false ? $timestamp : null;
    }

    private function formatTimestamp(int $timestamp): string
    {
        return date('Y-m-d H:i:s', $timestamp);
    }
}
