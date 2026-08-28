<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Controller\Adminhtml\Configure;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractConfigureAction;
use Magento\TwoFactorAuth\Model\UserConfig\HtmlAreaTokenVerifier;
use Magento\User\Model\User;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine\EmailOtp;

/**
 * "Enable Email OTP?" confirmation page (GET). Mirrors Google's Configure.php: extends
 * AbstractConfigureAction so that, like every other provider's configure step, activation is
 * only reachable through the same forced-enrollment token flow core already gates behind
 * (Controller\Adminhtml\Tfa\Requestconfig -> emailed link -> tfa-ct cookie ->
 * HtmlAreaTokenVerifier::isConfigTokenProvided()) rather than any authenticated session being
 * able to self-activate this provider outright.
 *
 * GET is intentionally side-effect-free: no config is written, no provider is activated, here.
 * That only happens in Post.php, on explicit user confirmation via the POST button on this page.
 */
class Index extends AbstractConfigureAction implements HttpGetActionInterface
{
    public function __construct(
        Action\Context $context,
        private readonly Session $session,
        private readonly PageFactory $pageFactory,
        private readonly TfaInterface $tfa,
        HtmlAreaTokenVerifier $tokenVerifier
    ) {
        parent::__construct($context, $tokenVerifier);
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
        return $this->pageFactory->create();
    }

    /**
     * @inheritDoc
     *
     * Mirrors Google's Configure.php: token-gated (parent::_isAllowed()), AND allowed for this
     * admin, AND not already active (once active, re-visiting this page should not be possible —
     * matches core's own pattern).
     */
    protected function _isAllowed()
    {
        if (!parent::_isAllowed()) {
            return false;
        }

        $user = $this->getUser();

        return
            $user &&
            $this->tfa->getProviderIsAllowed((int) $user->getId(), EmailOtp::CODE) &&
            !$this->tfa->getProvider(EmailOtp::CODE)->isActive((int) $user->getId());
    }
}
