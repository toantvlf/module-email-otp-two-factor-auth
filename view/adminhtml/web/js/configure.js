/**
 * Drives the "Enable Email OTP?" confirmation page (view/adminhtml/templates/configure.phtml).
 * GET on Controller\Adminhtml\Configure\Index never activates anything — activation only
 * happens here, on an explicit user click that POSTs to tvtemailotp/configure/post.
 */
define([
    'jquery',
    'mage/translate'
], function ($, $t) {
    'use strict';

    return function (config, element) {
        var $root = $(element),
            $confirmButton = $root.find('#tvt-email-otp-configure-confirm'),
            $message = $root.find('#tvt-email-otp-configure-message');

        /**
         * @param {String} text
         * @param {Boolean} isError
         */
        function showMessage(text, isError) {
            $message
                .text(text || '')
                .toggleClass('tvt-email-otp-message-error', Boolean(isError))
                .prop('hidden', !text);
        }

        $confirmButton.on('click', function () {
            $confirmButton.prop('disabled', true);
            showMessage('', false);

            $.post(config.confirmUrl, {})
                .done(function (response) {
                    if (response && response.success && response.redirectUrl) {
                        window.location.href = response.redirectUrl;
                        return;
                    }
                    showMessage(
                        (response && response.message) || $t('Unable to enable Email OTP.'),
                        true
                    );
                    $confirmButton.prop('disabled', false);
                })
                .fail(function () {
                    showMessage($t('There was an internal error. Please try again.'), true);
                    $confirmButton.prop('disabled', false);
                });
        });
    };
});
