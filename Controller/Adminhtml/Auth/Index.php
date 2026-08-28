<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Controller\Adminhtml\Auth;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractAction;
use Magento\User\Model\User;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpIssueOutcome;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine\EmailOtp;

/**
 * Email OTP code-entry page (GET) — mirrors
 * vendor/magento/module-two-factor-auth/Controller/Adminhtml/Google/Auth.php structurally.
 *
 * Unlike Google's Auth.php (which has no side effect beyond setDefaultProvider() — TOTP codes
 * are computed on demand, never issued/stored), this controller's execute() is where a fresh
 * code actually gets generated and emailed, via EmailOtp::issueCodeForAuthPage() — which itself
 * skips sending if a still-usable code already exists, so reloading this page repeatedly does
 * not spam a new email every time.
 */
class Index extends AbstractAction implements HttpGetActionInterface
{
    public function __construct(
        Action\Context $context,
        private readonly Session $session,
        private readonly PageFactory $pageFactory,
        private readonly TfaInterface $tfa,
        private readonly EmailOtp $emailOtp
    ) {
        parent::__construct($context);
    }

    private function getUser(): ?User
    {
        return $this->session->getUser();
    }

    /**
     * @inheritDoc
     */
    public function execute()
    {
        $user = $this->getUser();

        // _isAllowed() (below) already guarantees $user is non-null before dispatch() lets
        // execute() run at all — see AbstractAction::dispatch() in module-two-factor-auth.
        $outcome = $this->emailOtp->issueCodeForAuthPage($user);

        if ($outcome === OtpIssueOutcome::MAIL_FAILED) {
            // Fail loud: the admin has no code and no way to get one right now. A silent
            // failure here would leave them stuck on this page with no explanation.
            $this->messageManager->addErrorMessage(
                __(
                    'We were unable to send your verification code email. '
                    . 'Please contact your site administrator or try "Resend code" shortly.'
                )
            );
        }

        return $this->pageFactory->create();
    }

    /**
     * @inheritDoc
     *
     * Identical double-check to Google's Auth.php: the provider must be allowed for this admin
     * AND already activated for this admin — both read straight from Magento\TwoFactorAuth\Api\
     * TfaInterface, not from anything this module controls itself.
     */
    protected function _isAllowed()
    {
        $user = $this->getUser();

        return
            $user &&
            $this->tfa->getProviderIsAllowed((int) $user->getId(), EmailOtp::CODE) &&
            $this->tfa->getProvider(EmailOtp::CODE)->isActive((int) $user->getId());
    }
}
