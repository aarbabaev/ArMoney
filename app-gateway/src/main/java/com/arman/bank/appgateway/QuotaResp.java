package com.arman.bank.appgateway;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Private RESP2 codec, bounded independently of TLS records/fragmentation. No inline commands. */
final class QuotaResp {
    private QuotaResp() {}
    static void write(OutputStream output, String... parts) throws IOException {
        if (parts.length > 16) throw invalid();
        output.write(("*" + parts.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
        int total = 0;
        for (var part : parts) {
            byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > 512 || (total += bytes.length) > 4096) throw invalid();
            output.write(("$" + bytes.length + "\r\n").getBytes(StandardCharsets.US_ASCII)); output.write(bytes); output.write('\r'); output.write('\n');
        }
        output.flush();
    }
    static Object read(InputStream input) throws IOException { return new Reader(input).value(0); }
    static long number(Object value, long min, long max) throws IOException {
        if (!(value instanceof Long n) || n < min || n > max) throw invalid(); return n;
    }
    static long decimal(Object value, long maximum) throws IOException {
        if (!(value instanceof String s) || !s.matches("0|[1-9][0-9]{0,15}")) throw invalid();
        try { long result = Long.parseLong(s); if (result > maximum) throw invalid(); return result; }
        catch (NumberFormatException failure) { throw invalid(); }
    }
    private static IOException invalid() { return new IOException("Invalid quota protocol response"); }
    private static final class Reader {
        private final InputStream input;
        private int consumed;
        Reader(InputStream input) { this.input = input; }
        private int next() throws IOException {
            if (++consumed > 4096) throw invalid(); int value = input.read(); if (value < 0) throw invalid(); return value;
        }
        private String line() throws IOException {
            var bytes = new ByteArrayOutputStream();
            while (true) {
                int value = next();
                if (value == '\r') { if (next() != '\n') throw invalid(); break; }
                if (value < 32 || value > 126 || bytes.size() >= 128) throw invalid(); bytes.write(value);
            }
            return bytes.toString(StandardCharsets.US_ASCII);
        }
        private long integerLine(boolean nil) throws IOException {
            String s = line();
            if (!s.matches("0|-[1-9][0-9]{0,15}|[1-9][0-9]{0,15}")) throw invalid();
            try { return Long.parseLong(s); } catch (NumberFormatException failure) { throw invalid(); }
        }
        Object value(int depth) throws IOException {
            if (depth > 2) throw invalid();
            return switch (next()) {
                case '+' -> line();
                case '-' -> { line(); throw invalid(); } // Never expose Redis error text (may include arguments).
                case ':' -> integerLine(false);
                case '$' -> {
                    long count = integerLine(true);
                    if (count == -1) yield null;
                    if (count < 0 || count > 512) throw invalid();
                    byte[] bytes = new byte[(int)count];
                    for (int i = 0; i < bytes.length; i++) { int b = next(); if (b < 32 || b > 126) throw invalid(); bytes[i] = (byte)b; }
                    if (next() != '\r' || next() != '\n') throw invalid();
                    yield new String(bytes, StandardCharsets.US_ASCII);
                }
                case '*' -> {
                    long count = integerLine(false);
                    if (count < 0 || count > 16) throw invalid();
                    var values = new ArrayList<Object>((int)count);
                    for (int i = 0; i < count; i++) values.add(value(depth + 1));
                    yield values;
                }
                default -> throw invalid();
            };
        }
    }
}
