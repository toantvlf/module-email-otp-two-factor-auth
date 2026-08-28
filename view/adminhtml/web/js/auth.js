/**
 * Drives the code-entry page (view/adminhtml/templates/auth.phtml). Uses jQuery's $.post()
 * deliberately, not a raw fetch() — jQuery sets the X-Requested-With: XMLHttpRequest header
 * automatically, which is what lets Magento\Framework\App\Request\CsrfValidator skip the
 * form_key check for this POST (see that class's validateRequest()); a raw fetch() call
 * without that header would otherwise be rejected as a non-AJAX POST missing form_key.
 */
define([
    'jquery',
    'mage/translate'
], function ($, $t) {
    'use strict';

    return function (config, element) {
        var $root = $(element),
            $form = $root.find('#tvt-email-otp-form'),
            $codeInput = $root.find('#tfa_code'),
            $submitButton = $root.find('#tvt-email-otp-submit'),
            $resendButton = $root.find('#tvt-email-otp-resend'),
            $message = $root.find('#tvt-email-otp-message');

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

        /**
         * @param {Boolean} isBusy
         */
        function setBusy(isBusy) {
            $submitButton.prop('disabled', isBusy);
            $resendButton.prop('disabled', isBusy);
        }

        $form.on('submit', function (event) {
            event.preventDefault();
            setBusy(true);
            showMessage('', false);

            $.post(config.verifyUrl, {tfa_code: $.trim($codeInput.val())})
                .done(function (response) {
                    if (response && response.success) {
                        window.location.href = config.successUrl;
                        return;
                    }
                    showMessage((response && response.message) || $t('Invalid code'), true);
                    $codeInput.val('').trigger('focus');
                })
                .fail(function () {
                    showMessage($t('There was an internal error trying to verify your code.'), true);
                })
                .always(function () {
                    setBusy(false);
                });
        });

        $resendButton.on('click', function () {
            setBusy(true);
            showMessage('', false);

            $.post(config.resendUrl, {})
                .done(function (response) {
                    showMessage(
                        (response && response.message) || '',
                        !(response && response.success)
                    );
                })
                .fail(function () {
                    showMessage($t('There was an internal error trying to resend your code.'), true);
                })
                .always(function () {
                    setBusy(false);
                });
        });
    };
});
