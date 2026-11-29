package com.arman.bank.ledgerservice.infrastructure;

import com.arman.bank.ledgerservice.domain.Transfer;
import com.arman.bank.ledgerservice.domain.TransferResult;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.*;
import java.security.MessageDigest;

/** Service-local v1 wire contract. Producer labels supplement broker ACLs, never authenticate callers. */
public final class LedgerMessage {
    public static final String COMMAND_TOPIC = "armoney.ledger.transfer.commands.v1";
    public static final String RESULT_TOPIC = "armoney.ledger.transfer.results.v1";
    public static final int MAX_BYTES = 16 * 1024;
    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .streamReadConstraints(com.fasterxml.jackson.core.StreamReadConstraints.builder()
            .maxNestingDepth(12).maxStringLength(MAX_BYTES).maxNumberLength(20).build()).build())
        .enable(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    public record Command(UUID eventId, UUID sagaId, UUID correlationId, UUID requester, Transfer transfer) {}
    private LedgerMessage() {}

    public static Command command(String key, byte[] bytes) {
        try {
            if (bytes == null || bytes.length > MAX_BYTES) throw new IllegalArgumentException();
            String utf8 = java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
            var node = JSON.readTree(utf8);
            if (node == null || !node.isObject() || !node.path("schema_version").isIntegralNumber()
                || !node.path("schema_version").canConvertToInt() || node.path("schema_version").intValue() != 1
                || !"PostTransfer".equals(text(node, "message_type"))
                || !"payment-service".equals(text(node, "producer"))) throw new IllegalArgumentException();
            UUID payment = uuid(node, "payment_id"), saga = uuid(node, "saga_id");
            if (!payment.toString().equals(key) || !payment.equals(saga)) throw new IllegalArgumentException();
            UUID event = uuid(node, "event_id"), correlation = uuid(node, "correlation_id");
            uuid(node, "causation_id");
            var occurred = text(node, "occurred_at");
            if (!occurred.endsWith("Z")) throw new IllegalArgumentException();
            Instant.parse(occurred);
            positive(node, "aggregate_version");
            var payload = node.path("payload");
            if (!payload.isObject() || !"AED".equals(text(payload, "currency"))) throw new IllegalArgumentException();
            return new Command(event, saga, correlation, uuid(payload, "requester_id"), new Transfer(payment,
                uuid(payload, "debit_account_id"), uuid(payload, "credit_account_id"), Currency.getInstance("AED"),
                positive(payload, "amount_minor")));
        } catch (Exception invalid) { throw new IllegalArgumentException("INVALID_COMMAND"); }
    }

    public static byte[] result(Command command, TransferResult result, UUID event, Instant occurred) {
        try {
            var envelope = new LinkedHashMap<String, Object>();
            envelope.put("schema_version", 1); envelope.put("message_type", "TransferResult");
            envelope.put("event_id", event.toString()); envelope.put("payment_id", result.transfer().paymentId().toString());
            envelope.put("saga_id", command.sagaId().toString()); envelope.put("correlation_id", command.correlationId().toString());
            envelope.put("causation_id", command.eventId().toString()); envelope.put("producer", "ledger-service");
            envelope.put("occurred_at", occurred.toString()); envelope.put("aggregate_version", 1);
            var transfer = result.transfer();
            envelope.put("payload", Map.of("requester_id", command.requester().toString(), "debit_account_id", transfer.debitAccountId().toString(),
                "credit_account_id", transfer.creditAccountId().toString(), "currency", "AED", "amount_minor", transfer.amountMinor(),
                "outcome", result.outcome().name()));
            byte[] bytes = JSON.writeValueAsBytes(envelope);
            if (bytes.length > MAX_BYTES) throw new IllegalStateException("RESULT_TOO_LARGE");
            return bytes;
        } catch (java.io.IOException invalid) { throw new IllegalStateException("RESULT_ENCODING_FAILED"); }
    }

    public static String hash(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes == null ? new byte[0] : bytes)); }
        catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    private static String text(JsonNode node, String field) {
        var value = node.path(field);
        if (!value.isTextual()) throw new IllegalArgumentException();
        return value.textValue();
    }
    private static UUID uuid(JsonNode node, String field) {
        String value = text(node, field); UUID id = UUID.fromString(value);
        if (!id.toString().equals(value)) throw new IllegalArgumentException();
        return id;
    }
    private static long positive(JsonNode node, String field) {
        var value = node.path(field);
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() <= 0) throw new IllegalArgumentException();
        return value.longValue();
    }
}
