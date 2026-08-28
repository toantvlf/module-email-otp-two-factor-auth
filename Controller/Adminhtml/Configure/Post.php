<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Controller\Adminhtml\Configure;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Exception\NoSuchEntityException;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractConfigureAction;
use Magento\TwoFactorAuth\Model\AlertInterface;
use Magento\TwoFactorAuth\Model\UserConfig\HtmlAreaTokenVerifier;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine\EmailOtp;

/**
 * Explicit-confirmation activation step — only reachable by an actual POST from Index's
 * confirmation button (see view/adminhtml/templates/configure.phtml), never as a GET
 * side-effect. Marks the provider "configured" (so it shows up with a "Reset" option in
 * System > All Users, since canReset=true in etc/di.xml's virtualType — see Magento\
 * TwoFactorAuth\Model\Provider::isConfigured()/isResetAllowed()) and then activates it.
 *
 * Extends AbstractConfigureAction (mirrors Google's Configurepost.php) so this cannot be reached
 * by an arbitrary authenticated session — only through the same forced-enrollment token flow
 * (tfa-ct cookie / HtmlAreaTokenVerifier) every other provider's activation is gated behind.
 */
class Post extends AbstractConfigureAction implements HttpPostActionInterface
{
    public function __construct(
        Action\Context $context,
        private readonly Session $session,
        private readonly JsonFactory $jsonFactory,
        private readonly UserConfigManagerInterface $userConfigManager,
        private readonly TfaInterface $tfa,
        private readonly AlertInterface $alert,
        HtmlAreaTokenVerifier $tokenVerifier
    ) {
        parent::__construct($context, $tokenVerifier);
    }

    /**
     * @inheritdoc
     *
     * @throws NoSuchEntityException
     */
    public function execute()
    {
        $user = $this->session->getUser();
        $userId = (int) $user->getId();
        $response = $this->jsonFactory->create();

        // Email OTP has no persistent secret to configure (unlike Google's TOTP shared secret),
        // so there is nothing else to store here beyond this "configured" marker.
        $this->userConfigManager->setProviderConfig($userId, EmailOtp::CODE, ['configured' => true]);
        $this->userConfigManager->activateProviderConfiguration($userId, EmailOtp::CODE);

        $this->alert->event(
            'TVTCommerce_EmailOtpTwoFactorAuth',
            'Email OTP two-factor authentication enabled',
            AlertInterface::LEVEL_INFO,
            $user->getUserName()
        );

        return $response->setData([
            'success' => true,
            'redirectUrl' => $this->_url->getUrl('tvtemailotp/auth/index'),
        ]);
    }

    /**
     * @inheritDoc
     */
    protected function _isAllowed()
    {
        if (!parent::_isAllowed()) {
            return false;
        }

        $user = $this->session->getUser();

        return
            $user &&
            $this->tfa->getProviderIsAllowed((int) $user->getId(), EmailOtp::CODE) &&
            !$this->tfa->getProvider(EmailOtp::CODE)->isActive((int) $user->getId());
    }
}
