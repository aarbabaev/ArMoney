package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.domain.Payment;
import com.arman.bank.paymentservice.application.PaymentPeers;
import com.fasterxml.jackson.core.*;
import com.fasterxml.jackson.databind.*;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Service-local v1 wire schema. No business types are shared with ledger. */
public final class SagaMessages {
    public static final String COMMANDS = "armoney.ledger.transfer.commands.v1";
    public static final String RESULTS = "armoney.ledger.transfer.results.v1";
    public static final String OUTCOMES = "armoney.payment.outcomes.v1";
    public static final int MAX_BYTES = 16384;
    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(12).maxStringLength(MAX_BYTES).maxNumberLength(20).build()).build());
    private SagaMessages() {}
    public record Result(UUID eventId, UUID paymentId, UUID correlationId, UUID causationId, UUID requesterId,
                         UUID debitId, UUID creditId, long amount, PaymentPeers.Outcome outcome) {}
    public static byte[] command(Payment p, UUID event, UUID correlation, UUID admission) {
        return envelope(p, event, correlation, admission, "PostTransfer", 1, commandPayload(p));
    }
    public static byte[] terminal(Payment p, UUID event, UUID correlation, UUID evidence) {
        var payload = new LinkedHashMap<String,Object>();
        payload.put("requester_id", p.requesterId().toString()); payload.put("recipient_id", p.request().recipientId().toString());
        payload.put("currency", "AED"); payload.put("amount_minor", p.request().amountMinor()); payload.put("rejection_reason", p.rejectionReason());
        return envelope(p, event, correlation, evidence, "COMPLETED".equals(p.status()) ? "PaymentCompleted" : "PaymentRejected", 2, payload);
    }
    private static Map<String,Object> commandPayload(Payment p) {
        return Map.of("requester_id", p.requesterId().toString(), "debit_account_id", p.debitAccountId().toString(),
                "credit_account_id", p.creditAccountId().toString(), "currency", "AED", "amount_minor", p.request().amountMinor());
    }
    private static byte[] envelope(Payment p, UUID event, UUID correlation, UUID cause, String type, long version, Map<String,Object> payload) {
        var body = new LinkedHashMap<String,Object>();
        body.put("schema_version", 1); body.put("message_type",type); body.put("event_id",event.toString());
        body.put("payment_id", p.id().toString()); body.put("saga_id",p.id().toString()); body.put("correlation_id",correlation.toString());
        body.put("causation_id",cause.toString()); body.put("producer","payment-service");
        body.put("occurred_at", (version == 1 ? p.createdAt() : p.updatedAt()).toString()); body.put("aggregate_version",version); body.put("payload",payload);
        try { byte[] bytes = JSON.writeValueAsBytes(body); if(bytes.length > MAX_BYTES) throw new IllegalArgumentException("message_size"); return bytes; }
        catch (java.io.IOException e) { throw new IllegalArgumentException("message_encoding",e); }
    }
    public static Result result(String recordKey, byte[] bytes) {
        try {
            if (bytes == null || bytes.length == 0 || bytes.length > MAX_BYTES) throw new IllegalArgumentException();
            String utf8 = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            JsonNode n;
            try(var parser = JSON.createParser(utf8)) { n = JSON.readTree(parser); if(parser.nextToken()!=null) throw new IllegalArgumentException(); }
            if(n == null || !n.isObject() || number(n,"schema_version") != 1 || !"TransferResult".equals(text(n,"message_type"))
                || !"ledger-service".equals(text(n,"producer")) || number(n,"aggregate_version") < 1) throw new IllegalArgumentException();
            var id = uuid(n,"payment_id");
            if (!id.toString().equals(recordKey) || !id.equals(uuid(n,"saga_id"))) throw new IllegalArgumentException();
            String when = text(n,"occurred_at"); if(!when.endsWith("Z")) throw new IllegalArgumentException(); Instant.parse(when);
            var p = n.path("payload"); long amount = number(p,"amount_minor");
            if (!p.isObject() || !"AED".equals(text(p,"currency")) || amount <= 0) throw new IllegalArgumentException();
            UUID debit = uuid(p,"debit_account_id"), credit = uuid(p,"credit_account_id"); if(debit.equals(credit)) throw new IllegalArgumentException();
            return new Result(uuid(n,"event_id"),id,uuid(n,"correlation_id"),uuid(n,"causation_id"),uuid(p,"requester_id"),
                    debit,credit,amount,PaymentPeers.Outcome.valueOf(text(p,"outcome")));
        } catch (Exception e) { throw new IllegalArgumentException("invalid_ledger_event"); }
    }
    private static String text(JsonNode n, String field) { var v=n.path(field); if(!v.isTextual()) throw new IllegalArgumentException(); return v.textValue(); }
    private static long number(JsonNode n,String field) { var v=n.path(field); if(!v.isIntegralNumber()||!v.canConvertToLong()) throw new IllegalArgumentException(); return v.longValue(); }
    private static UUID uuid(JsonNode n,String field) { String s=text(n,field); UUID id=UUID.fromString(s); if(!id.toString().equals(s)) throw new IllegalArgumentException(); return id; }
    public static String hash(byte[] bytes) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes == null ? new byte[0] : bytes)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
