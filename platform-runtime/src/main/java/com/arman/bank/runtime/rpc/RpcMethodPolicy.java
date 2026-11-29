package com.arman.bank.runtime.rpc;

import io.grpc.Metadata;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;

/** Explicit technical credential and bounds policy for one named unary method. */
public final class RpcMethodPolicy {
    private final String header;
    private final Map<String, List<String>> writers;
    private final Map<String, Integer> context;
    private final boolean core;
    private final int requestBytes, responseBytes;
    private final Duration cap;

    private RpcMethodPolicy(String header, Map<String, List<String>> writers, boolean core,
            int requestBytes, int responseBytes, Duration cap, Map<String, Integer> context) {
        validateBounds(requestBytes, responseBytes, cap);
        if (header == null || !header.matches("[a-z][a-z0-9-]{0,63}") || !credentialHeader(header)
                || core != header.equals("x-service-key")) throw invalid();
        this.header = header; this.core = core; this.requestBytes = requestBytes;
        this.responseBytes = responseBytes; this.cap = cap;
        Map<String, List<String>> copy = new LinkedHashMap<>();
        Set<String> secrets = new HashSet<>();
        writers.forEach((writer, keys) -> {
            if (writer == null || !writer.matches("[A-Za-z0-9._-]{1,64}") || keys == null || keys.isEmpty() || keys.size() > 2)
                throw invalid();
            List<String> values = new ArrayList<>();
            for (String key : keys) {
                if (core) validateKey(key); else validatePurposeKey(key);
                if (!secrets.add(key)) throw invalid(); // Ambiguous writers or duplicate rotation slots.
                values.add(key);
            }
            copy.put(writer, List.copyOf(values));
        });
        if (copy.isEmpty()) throw invalid();
        this.writers = Collections.unmodifiableMap(copy);
        Map<String, Integer> fields = new LinkedHashMap<>();
        context.forEach((name, bound) -> {
            if (core || name == null || !name.matches("[a-z][a-z0-9-]{0,63}") || credentialHeader(name)
                    || name.equals("authorization") || name.startsWith("x-identity-")
                    || bound == null || bound < 1 || bound > 8199) throw invalid();
            fields.put(name, bound);
        });
        this.context = Collections.unmodifiableMap(fields);
    }
    public static RpcMethodPolicy core(String key) {
        return new RpcMethodPolicy("x-service-key", Map.of("core", List.of(key)), true,
            RpcLimits.REQUEST_BYTES, RpcLimits.RESPONSE_BYTES, Duration.ofSeconds(20), Map.of());
    }
    public static RpcMethodPolicy purpose(String metadataName, Map<String, List<String>> writerKeys,
            int requestBytes, int responseBytes, Duration cap) {
        return purpose(metadataName, writerKeys, requestBytes, responseBytes, cap, Map.of());
    }
    /** Context fields are required, bounded opaque values, never requester authority. */
    public static RpcMethodPolicy purpose(String metadataName, Map<String, List<String>> writerKeys,
            int requestBytes, int responseBytes, Duration cap, Map<String, Integer> requiredContext) {
        return new RpcMethodPolicy(metadataName, writerKeys, false, requestBytes, responseBytes, cap, requiredContext);
    }
    static void validateKey(String key) { if (key == null || !key.matches("[!-~]{32,256}")) throw invalid(); }
    static void validatePurposeKey(String key) { if (key == null || !key.matches("[!-~]{32,512}")) throw invalid(); }
    static void validateBounds(int request, int response, Duration cap) {
        if (request < 1 || request > 12288 || response < 1 || response > 131072 || cap == null
                || cap.isNegative() || cap.isZero() || cap.compareTo(Duration.ofSeconds(30)) > 0) throw invalid();
    }
    static boolean credentialHeader(String name) {
        return name.equals("x-service-key") || name.equals("x-gateway-assistant-key") || name.equals("x-assistant-gateway-key")
            || name.startsWith("x-armoney-") && name.endsWith("-key");
    }
    static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid private RPC policy"); }
    static void validateMethods(Map<String, ?> policies) {
        if (policies == null || policies.isEmpty()) throw invalid();
        for (var entry : policies.entrySet())
            if (entry.getKey() == null || !entry.getKey().matches("[A-Za-z][A-Za-z0-9_.]*/[A-Za-z][A-Za-z0-9_]*")
                    || entry.getValue() == null) throw invalid();
    }
    static void rejectOtherCredentials(Metadata headers, String expected) {
        for (String name : headers.keys()) if (credentialHeader(name) && !name.equals(expected)) throw invalid();
    }
    RpcPrincipal authenticate(Metadata headers) {
        rejectOtherCredentials(headers, header);
        String supplied = RpcMetadata.single(headers, Metadata.Key.of(header, Metadata.ASCII_STRING_MARSHALLER), core ? 256 : 512);
        if (supplied == null) throw invalid();
        String writer = null;
        byte[] bytes = supplied.getBytes(StandardCharsets.US_ASCII);
        for (var entry : writers.entrySet()) for (String value : entry.getValue())
            if (MessageDigest.isEqual(bytes, value.getBytes(StandardCharsets.US_ASCII))) writer = entry.getKey();
        if (writer == null) throw invalid();
        if (!core && (headers.keys().stream().anyMatch(name -> name.startsWith("x-identity-"))
                || headers.containsKey(RpcMetadata.AUTHORIZATION))) throw invalid();
        Map<String, String> values = new HashMap<>();
        for (String name : headers.keys()) if (name.equals("x-assistant-delegation") && !context.containsKey(name)) throw invalid();
        context.forEach((name, bound) -> {
            String value = RpcMetadata.single(headers, Metadata.Key.of(name, Metadata.ASCII_STRING_MARSHALLER), bound);
            if (value == null) throw invalid();
            values.put(name, value);
        });
        return new RpcPrincipal(writer, values);
    }
    boolean core() { return core; }
    String header() { return header; }
    Map<String, List<String>> writers() { return writers; }
    int requestBytes() { return requestBytes; }
    int responseBytes() { return responseBytes; }
    Duration cap() { return cap; }
    @Override public String toString() { return "RpcMethodPolicy[credentials=REDACTED]"; }
}
