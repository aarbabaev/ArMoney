package com.arman.bank.runtime.rpc;

import io.grpc.MethodDescriptor;
import java.io.IOException;

final class RpcLimits {
    static final int REQUEST_BYTES = 4096, RESPONSE_BYTES = 131072, METADATA_BYTES = 16384, CAPACITY = 16;
    static final long MAX_CALL_SECONDS = 20;
    private RpcLimits() {}
    static <T> boolean fits(MethodDescriptor.Marshaller<T> marshaller, T value, int limit) {
        try (var stream = marshaller.stream(value)) {
            // Read only limit + 1 bytes, without buffering the entire serialized message.
            byte[] block = new byte[1024];
            int remaining = limit + 1;
            while (remaining > 0) {
                int read = stream.read(block, 0, Math.min(block.length, remaining));
                if (read == -1) return true;
                if (read == 0) {
                    if (stream.read() == -1) return true;
                    remaining--;
                } else remaining -= read;
            }
            return false;
        } catch (IOException | RuntimeException failure) { return false; }
    }
}
