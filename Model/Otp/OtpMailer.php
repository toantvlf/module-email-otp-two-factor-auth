<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp;

use Magento\Framework\App\Area;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Store\Model\StoreManagerInterface;
use Magento\User\Api\Data\UserInterface;

/**
 * Sends the OTP code email via Magento\Framework\Mail\Template\TransportBuilder — the same
 * TransportBuilder + etc/email_templates.xml pattern module-smtp-config's SendTest controller
 * and module-ai-copilot's SendDailyDigest cron use, so this rides whatever SMTP transport is
 * already configured for the store (no separate mail path of its own).
 *
 * Deliberately does NOT catch exceptions itself — send() lets Magento\Framework\Exception\
 * MailException (or anything else) propagate. The caller, Model\Provider\Engine\EmailOtp,
 * catches it and reports OtpIssueOutcome::MAIL_FAILED so the admin sees a clear "we couldn't
 * send your code" message instead of the failure being silently swallowed here.
 */
class OtpMailer
{
    private const TEMPLATE_ID = 'tvt_email_otp_two_factor_auth_code';

    /** Kept in sync with OtpCodeManager::CODE_LIFETIME_SECONDS / 60 for the email copy. */
    private const CODE_LIFETIME_MINUTES = 10;

    public function __construct(
        private readonly TransportBuilder $transportBuilder,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    /**
     * @throws \Magento\Framework\Exception\MailException
     * @throws \Magento\Framework\Exception\LocalizedException
     */
    public function send(UserInterface $user, string $code): void
    {
        $to = (string) $user->getEmail();
        $store = $this->storeManager->getStore();

        $transport = $this->transportBuilder
            ->setTemplateIdentifier(self::TEMPLATE_ID)
            ->setTemplateOptions([
                'area' => Area::AREA_ADMINHTML,
                'store' => $store->getId(),
            ])
            ->setTemplateVars([
                'store_name' => $store->getName(),
                'code' => $code,
                'expires_minutes' => self::CODE_LIFETIME_MINUTES,
            ])
            ->setFromByScope('general', $store->getId())
            ->addTo($to)
            ->getTransport();

        $transport->sendMessage();
    }
}
