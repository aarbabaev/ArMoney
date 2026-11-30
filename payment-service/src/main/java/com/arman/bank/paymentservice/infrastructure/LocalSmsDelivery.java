package com.arman.bank.paymentservice.infrastructure;
import com.arman.bank.paymentservice.application.*;
import com.fasterxml.jackson.databind.*;
import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
/** Bounded private Auth and local sandbox HTTP only; no recipient/body/token logging. */
public final class LocalSmsDelivery implements SmsDelivery,AutoCloseable {
    private static final ObjectMapper JSON=new ObjectMapper()
        .enable(com.fasterxml.jackson.core.JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final URI auth,sandbox;
    private final SmsContactLookup lookup;
    private final String key,token;
    private final HttpClient client=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    public LocalSmsDelivery(SmsConfiguration config) { this(config, null); }
    public LocalSmsDelivery(SmsConfiguration config, SmsContactLookup lookup) { this(config.authOrigin,config.smsOrigin,config.contactKey,config.sendToken,false,lookup); }
    /** Loopback transport seam only for synthetic HTTP fixtures, never environment configurable. */
    LocalSmsDelivery(URI auth,URI sandbox,String key,String token,boolean fixture) {
        this(auth,sandbox,key,token,fixture,null);
    }
    LocalSmsDelivery(URI auth,URI sandbox,String key,String token,boolean fixture,SmsContactLookup lookup) {
        this.lookup=lookup;
        this.auth=SmsConfiguration.origin(auth.toString());
        if(fixture) {
            if(!"http".equals(sandbox.getScheme()) || !"127.0.0.1".equals(sandbox.getHost()) || sandbox.getPort()<1)
                throw new IllegalArgumentException("Invalid SMS fixture origin");
            this.sandbox=SmsConfiguration.origin(sandbox.toString());
        } else this.sandbox=SmsConfiguration.sandboxOrigin(sandbox.toString());
        this.key=Objects.requireNonNull(key);this.token=Objects.requireNonNull(token);
    }
    @Override public Optional<Contact> contact(UUID owner) throws Exception {
        if (lookup != null) return lookup.contact(owner);
        var r=exchange(HttpRequest.newBuilder(auth.resolve("/v1/internal/identities/"+owner+"/sms-contact"))
            .timeout(Duration.ofSeconds(4)).header("X-Service-Key",key).header("Accept","application/json").GET().build());
        if(r.statusCode()==404 || r.statusCode()==409) return Optional.empty();
        if(r.statusCode()!=200) throw new IOException("SMS contact unavailable");
        var j=json(r);
        if(j.size()!=4 || !j.path("identity_id").isTextual() || !owner.toString().equals(j.path("identity_id").textValue())
            || !j.path("phone_number").isTextual() || !j.path("phone_verified").isBoolean() || !j.path("phone_verified").booleanValue()
            || !j.path("contact_version").isIntegralNumber() || !j.path("contact_version").canConvertToLong())
            throw new IOException("Invalid SMS contact");
        return Optional.of(new Contact(owner,j.path("phone_number").textValue(),j.path("contact_version").longValue()));
    }
    @Override public Result send(SmsOutbox.Claim c,Contact recipient) throws Exception {
        if(!c.ownerId().equals(recipient.identityId())) throw new IOException("SMS owner mismatch");
        var payload=JSON.writeValueAsBytes(Map.of("destination",recipient.phone(),"text",text(c),"purpose","TRANSACTION_SMS"));
        try {
            var r=exchange(HttpRequest.newBuilder(sandbox.resolve("/api/messages")).timeout(Duration.ofSeconds(4))
                .header("Authorization","Bearer "+token).header("Idempotency-Key",dedup(c))
                .header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofByteArray(payload)).build());
            if(r.statusCode()==410) return Result.TOMBSTONED;
            if(Set.of(400,401,403,409,413).contains(r.statusCode())) return Result.PERMANENT_FAILURE;
            if(r.statusCode()!=200 && r.statusCode()!=201) return Result.RETRY;
            var j=json(r);
            if(j.size()!=3 || !j.path("id").isTextual() || !j.path("id").textValue().matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
                || !j.path("createdAt").isIntegralNumber() || !j.path("createdAt").canConvertToLong() || j.path("createdAt").longValue()<0
                || !j.path("replay").isBoolean() || j.path("replay").booleanValue()!=(r.statusCode()==200)) return Result.RETRY;
            return Result.ACCEPTED;
        } finally { Arrays.fill(payload,(byte)0); }
    }
    static String dedup(SmsOutbox.Claim c) { return "sms:"+c.paymentId()+":"+c.ownerId()+":"+c.type(); }
    static String text(SmsOutbox.Claim c) {
        String outcome=switch(c.type()) {
            case "PAYMENT_COMPLETED" -> "completed";
            case "PAYMENT_RECEIVED" -> "received";
            case "PAYMENT_REJECTED" -> "rejected";
            default -> throw new IllegalArgumentException("Invalid SMS event");
        };
        if(c.amountMinor()<1) throw new IllegalArgumentException("Invalid SMS amount");
        long fils=c.amountMinor()%100;
        return "ArMoney payment "+outcome+": AED "+(c.amountMinor()/100)+"."+(fils<10?"0":"")+fils+". Reference "+c.paymentId()+".";
    }
    private static JsonNode json(HttpResponse<byte[]> r) throws IOException {
        if(!r.headers().firstValue("Content-Type").orElse("").split(";",2)[0].strip().equalsIgnoreCase("application/json")) throw new IOException("Invalid SMS response");
        var j=JSON.readTree(r.body());if(j==null || !j.isObject()) throw new IOException("Invalid SMS response");return j;
    }
    private HttpResponse<byte[]> exchange(HttpRequest request) throws Exception {
        var pending=client.sendAsync(request,info->new BoundedBody());
        try { return pending.get(4,TimeUnit.SECONDS); }
        catch(InterruptedException interrupted) { pending.cancel(true);Thread.currentThread().interrupt();throw interrupted; }
        catch(Exception unavailable) { pending.cancel(true);throw new IOException("SMS dependency unavailable"); }
    }
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate=HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;private int size;private boolean failed;
        public CompletionStage<byte[]> getBody() { return delegate.getBody(); }
        public void onSubscribe(Flow.Subscription s) { subscription=s;delegate.onSubscribe(s); }
        public void onNext(List<ByteBuffer> chunks) {
            if(failed)return;
            for(var b:chunks) { if(b.remaining()>8192-size) {failed=true;subscription.cancel();delegate.onError(new IOException("SMS response exceeds limit"));return;}size+=b.remaining(); }
            delegate.onNext(chunks);
        }
        public void onError(Throwable failure) {delegate.onError(failure);}
        public void onComplete() {if(!failed)delegate.onComplete();}
    }
    @Override public void close() {client.shutdownNow();}
}
