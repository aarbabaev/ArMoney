package com.arman.bank.appgateway;

import com.arman.bank.rpc.assistant.v1.*;
import com.arman.bank.runtime.InternalHttp;
import com.arman.bank.runtime.rpc.*;
import com.fasterxml.jackson.databind.JsonNode;
import io.grpc.Channel;
import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.Locale;
import static com.arman.bank.appgateway.GatewayRpcClients.require;

/** Dedicated credential/channel only: no public bearer, owner or shared service key. */
final class AssistantRespondClient implements AssistantProxy.AssistantResponder, AutoCloseable {
    private final RpcChannels channel;
    private final AssistantRpcGrpc.AssistantRpcBlockingStub stub;
    static AssistantRespondClient open(Map<String,String> env, boolean assistantConfigured) throws IOException {
        if (!assistantConfigured) return null;
        var configuration = RpcConfiguration.fromPurpose(env);
        if (!configuration.outboundEnabled()) return null;
        var policy = RpcClientMethodPolicy.purpose("x-gateway-assistant-key", env.get("GATEWAY_ASSISTANT_KEY"), 4096, 32768, Duration.ofSeconds(30));
        var channel = RpcChannels.openPurpose(configuration, RpcEndpoint.parse(env.get("ASSISTANT_GRPC_TARGET")),
            Map.of(AssistantRpcGrpc.getRespondMethod().getFullMethodName(), policy));
        return new AssistantRespondClient(channel.channel(), channel);
    }
    AssistantRespondClient(Channel channel) { this(channel, null); }
    private AssistantRespondClient(Channel channel, RpcChannels owner) {
        this.stub = AssistantRpcGrpc.newBlockingStub(channel); this.channel = owner;
    }
    @Override public AssistantProxy.AssistantAnswer respond(String message, String delegation, long deadline) throws IOException {
        require(delegation != null && delegation.matches("[A-Za-z0-9_-]{43}"));
        long remaining = Math.min(deadline - System.nanoTime(), Duration.ofSeconds(30).toNanos());
        if (remaining <= 0) throw new IOException("Turn expired");
        var response = RpcCalls.boundedPurpose(RpcCalls.withPurposeContext(stub, Map.of("x-assistant-delegation", delegation)), Duration.ofNanos(remaining))
            .respond(RespondRequest.newBuilder().setMessage(message).build());
        if (response.hasRejection()) {
            int status = switch(response.getRejection().getCode()) {
                case INVALID_REQUEST -> 400; case INVALID_CREDENTIALS -> 401; case REQUEST_TOO_LARGE -> 413;
                case SERVER_BUSY -> 429; case SERVICE_UNAVAILABLE -> 503; default -> 503;
            };
            return new AssistantProxy.AssistantAnswer(status, null);
        }
        return new AssistantProxy.AssistantAnswer(200, () -> {
            require(response.hasAnswer());
            var result = project(response.getAnswer());
            // Public bounds and grounding validation follow the final Auth check.
            require(InternalHttp.JSON.writeValueAsBytes(result).length <= 32768);
            return result;
        });
    }
    static JsonNode project(Answer answer) {
        require(answer.hasReply() && answer.hasOutcome() && answer.hasFacts() && answer.getCitationsCount() <= 6 && answer.getProvenanceCount() <= 3);
        String outcome = switch(answer.getOutcome()) {
            case ANSWERED -> "answered"; case INSUFFICIENT_EVIDENCE -> "insufficient_evidence";
            case EMPTY_HISTORY -> "empty_history"; case CONFLICTING_EVIDENCE -> "conflicting_evidence";
            default -> throw new GatewayRpcClients.InvalidReply();
        };
        var result = InternalHttp.JSON.createObjectNode();
        result.put("reply", answer.getReply()); result.put("outcome", outcome);
        var citations = result.putArray("citations");
        for (var citation : answer.getCitationsList()) {
            require(citation.hasDocumentId() && citation.hasVersion() && citation.hasSection() && citation.hasExcerpt());
            citations.addObject().put("document_id", citation.getDocumentId()).put("version", citation.getVersion())
                .put("section", citation.getSection()).put("excerpt", citation.getExcerpt());
        }
        var facts = result.putObject("facts");
        if (answer.getFacts().hasWallets()) {
            require(answer.getFacts().getWallets().getWalletsCount() <= 10);
            var wallets = facts.putArray("wallets");
            for (var wallet : answer.getFacts().getWallets().getWalletsList()) {
                require(wallet.hasWalletId() && wallet.hasCurrency() && wallet.getCurrency() == Currency.AED && wallet.hasBalanceMinor());
                wallets.addObject().put("wallet_id", wallet.getWalletId()).put("currency", "AED").put("balance_minor", wallet.getBalanceMinor());
            }
        } else facts.putNull("wallets");
        if (answer.getFacts().hasLastTransaction()) {
            var payment = answer.getFacts().getLastTransaction();
            require(payment.hasId() && payment.hasCreatedAt() && payment.hasCurrency() && payment.getCurrency() == Currency.AED
                && payment.hasAmountMinor() && payment.hasDirection() && payment.hasStatus());
            String direction = switch(payment.getDirection()) {
                case INCOMING -> "incoming"; case OUTGOING -> "outgoing"; default -> throw new GatewayRpcClients.InvalidReply();
            };
            String status = switch(payment.getStatus()) {
                case PENDING, COMPLETED, REJECTED -> payment.getStatus().name(); default -> throw new GatewayRpcClients.InvalidReply();
            };
            facts.putObject("last_transaction").put("id", payment.getId()).put("created_at", payment.getCreatedAt())
                .put("currency", "AED").put("amount_minor", payment.getAmountMinor()).put("direction", direction).put("status", status);
        } else facts.putNull("last_transaction");
        var provenance = result.putArray("provenance");
        for (var row : answer.getProvenanceList()) {
            require(row.hasSource() && row.hasFetchedAt() && row.hasScope());
            String source = switch(row.getSource()) {
                case WALLET_SERVICE -> "wallet-service"; case PAYMENT_SERVICE -> "payment-service"; case POLICY_INDEX -> "policy-index";
                default -> throw new GatewayRpcClients.InvalidReply();
            };
            provenance.addObject().put("source", source).put("fetched_at", row.getFetchedAt()).put("scope", row.getScope());
        }
        return result;
    }
    @Override public void close() { if (channel != null) channel.close(); }
}
