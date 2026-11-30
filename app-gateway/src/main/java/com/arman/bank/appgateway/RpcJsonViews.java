package com.arman.bank.appgateway;

import java.util.*;
import java.time.Instant;
import static com.arman.bank.appgateway.GatewayRpcClients.require;

/** Explicit wire-to-public projections; absent security fields never acquire defaults. */
final class RpcJsonViews {
    private RpcJsonViews() {}
    static Map<String,Object> map(Object... pairs) {
        var result = new LinkedHashMap<String,Object>();
        for (int i = 0; i < pairs.length; i += 2) result.put((String)pairs[i], pairs[i+1]);
        return result;
    }
    static String uuid(String value) {
        try { require(UUID.fromString(value).toString().equals(value)); return value; }
        catch (IllegalArgumentException e) { throw new GatewayRpcClients.InvalidReply(); }
    }
    static String email(String value) {
        String email = value.strip().toLowerCase(Locale.ROOT);
        require(email.length() <= 254 && email.matches("[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"));
        return email;
    }
    static String instant(String value) {
        try { Instant.parse(value); return value; }
        catch (RuntimeException e) { throw new GatewayRpcClients.InvalidReply(); }
    }
    static String cursor(String value) { require(value.matches("[A-Za-z0-9_-]{1,512}")); return value; }
    static String text(String value, int limit) { require(value.codePointCount(0, value.length()) <= limit); return value; }
    static String displayName(String value) {
        require(!value.isBlank() && value.equals(value.strip()) && value.codePoints().noneMatch(Character::isISOControl));
        return text(value, 100);
    }
    static String phone(String value) { require(value.matches("\\+[1-9][0-9]{7,14}")); return value; }
    static Map<String,Object> identity(com.arman.bank.rpc.auth.v1.Identity value) {
        require(value.hasId());
        return map("id", uuid(value.getId()), "email", value.hasEmail() ? email(value.getEmail()) : null);
    }
    static Map<String,Object> session(com.arman.bank.rpc.auth.v1.Session value) {
        require(value.hasAccessToken() && value.getAccessToken().matches("[A-Za-z0-9_-]{43}") && value.hasTokenType()
            && value.getTokenType().equals("Bearer") && value.hasExpiresIn() && value.getExpiresIn() >= 0 && value.hasExpiresAt());
        return map("access_token", value.getAccessToken(), "token_type", value.getTokenType(),
            "expires_in", value.getExpiresIn(), "expires_at", instant(value.getExpiresAt()));
    }
    static Map<String,Object> profile(com.arman.bank.rpc.user.v1.Profile value, UUID owner) {
        require(value.hasId() && value.hasIdentityId() && value.hasDisplayName() && value.hasPhoneVerified());
        require(uuid(value.getIdentityId()).equals(owner.toString()));
        require(!value.getPhoneVerified() || value.hasPhoneNumber());
        return map("id", uuid(value.getId()), "identity_id", value.getIdentityId(), "display_name", displayName(value.getDisplayName()),
            "phone_number", value.hasPhoneNumber() ? phone(value.getPhoneNumber()) : null, "phone_verified", value.getPhoneVerified());
    }
    static Map<String,Object> recipient(com.arman.bank.rpc.user.v1.Recipient value) {
        require(value.hasIdentityId() && value.hasDisplayName() && value.hasPhoneNumber());
        return map("identity_id", uuid(value.getIdentityId()), "display_name", displayName(value.getDisplayName()), "phone_number", phone(value.getPhoneNumber()));
    }
    static Map<String,Object> wallet(com.arman.bank.rpc.wallet.v1.Wallet value, UUID owner) {
        require(value.hasId() && value.hasOwnerId() && value.hasCurrency() && value.hasStatus() && value.hasProvisioningStatus());
        require(uuid(value.getOwnerId()).equals(owner.toString()));
        require(value.getCurrency() == com.arman.bank.rpc.wallet.v1.Currency.AED);
        require(value.getStatus() == com.arman.bank.rpc.wallet.v1.WalletStatus.ACTIVE || value.getStatus() == com.arman.bank.rpc.wallet.v1.WalletStatus.CLOSED);
        require(value.getProvisioningStatus() == com.arman.bank.rpc.wallet.v1.ProvisioningStatus.READY || value.getProvisioningStatus() == com.arman.bank.rpc.wallet.v1.ProvisioningStatus.PENDING);
        require(value.hasLedgerAccountId() == (value.getProvisioningStatus() == com.arman.bank.rpc.wallet.v1.ProvisioningStatus.READY));
        return map("id", uuid(value.getId()), "owner_id", value.getOwnerId(), "currency", value.getCurrency().name(),
            "status", value.getStatus().name(), "provisioning_status", value.getProvisioningStatus().name(),
            "ledger_account_id", value.hasLedgerAccountId() ? uuid(value.getLedgerAccountId()) : null);
    }
    static Map<String,Object> balance(com.arman.bank.rpc.wallet.v1.Balance value, String walletId) {
        require(value.hasWalletId() && uuid(value.getWalletId()).equals(walletId) && value.hasCurrency()
            && value.getCurrency() == com.arman.bank.rpc.wallet.v1.Currency.AED && value.hasBalanceMinor() && value.getBalanceMinor() >= 0);
        return map("wallet_id", value.getWalletId(), "currency", "AED", "balance_minor", value.getBalanceMinor());
    }
    static Map<String,Object> payment(com.arman.bank.rpc.payment.v1.Payment value, UUID owner) {
        require(value.hasId() && value.hasRequesterId() && value.hasRecipientId() && value.hasSourceWalletId()
            && value.hasDestinationWalletId() && value.hasRecipientPhone() && value.hasCurrency() && value.hasAmountMinor()
            && value.hasStatus() && value.hasCreatedAt() && value.hasUpdatedAt());
        require(uuid(value.getRequesterId()).equals(owner.toString()) || uuid(value.getRecipientId()).equals(owner.toString())
            && value.getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.COMPLETED);
        require(value.getCurrency() == com.arman.bank.rpc.payment.v1.Currency.AED && value.getAmountMinor() > 0);
        require(value.getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.PENDING
            || value.getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.COMPLETED || value.getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.REJECTED);
        if (value.hasRejectionReason()) require(value.getRejectionReason() == com.arman.bank.rpc.payment.v1.PaymentRejectionReason.INSUFFICIENT_FUNDS
            || value.getRejectionReason() == com.arman.bank.rpc.payment.v1.PaymentRejectionReason.INVALID_ACCOUNT || value.getRejectionReason() == com.arman.bank.rpc.payment.v1.PaymentRejectionReason.BALANCE_LIMIT);
        require((value.getStatus() == com.arman.bank.rpc.payment.v1.PaymentStatus.REJECTED) == value.hasRejectionReason());
        return map("id", uuid(value.getId()), "requester_id", uuid(value.getRequesterId()), "recipient_id", uuid(value.getRecipientId()),
            "source_wallet_id", uuid(value.getSourceWalletId()), "destination_wallet_id", uuid(value.getDestinationWalletId()),
            "recipient_phone", phone(value.getRecipientPhone()), "currency", "AED", "amount_minor", value.getAmountMinor(),
            "status", value.getStatus().name(), "rejection_reason", value.hasRejectionReason() ? value.getRejectionReason().name() : null,
            "created_at", instant(value.getCreatedAt()), "updated_at", instant(value.getUpdatedAt()));
    }
    static Map<String,Object> notification(com.arman.bank.rpc.payment.v1.Notification value) {
        require(value.hasId() && value.hasPaymentId() && value.hasType() && value.hasCurrency() && value.hasAmountMinor() && value.hasCreatedAt());
        require(value.getType() == com.arman.bank.rpc.payment.v1.NotificationType.PAYMENT_COMPLETED
            || value.getType() == com.arman.bank.rpc.payment.v1.NotificationType.PAYMENT_REJECTED || value.getType() == com.arman.bank.rpc.payment.v1.NotificationType.PAYMENT_RECEIVED);
        require(value.getCurrency() == com.arman.bank.rpc.payment.v1.Currency.AED && value.getAmountMinor() > 0);
        return map("id", uuid(value.getId()), "payment_id", uuid(value.getPaymentId()), "type", value.getType().name(),
            "currency", "AED", "amount_minor", value.getAmountMinor(), "created_at", instant(value.getCreatedAt()),
            "read_at", value.hasReadAt() ? instant(value.getReadAt()) : null);
    }
}
