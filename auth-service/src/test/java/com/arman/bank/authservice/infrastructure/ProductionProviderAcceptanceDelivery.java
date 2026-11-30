package com.arman.bank.authservice.infrastructure;

import com.arman.bank.runtime.Database;
import com.arman.bank.authservice.domain.Verification.Purpose;
import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*;

/** Actual transport capture only. No enrollment/issue/consume/status calls or direct payload decryption. */
final class ProductionProviderAcceptanceDelivery implements AutoCloseable {
    private record Capture(ProductionProviderAcceptanceEvidence.Delivery metadata,UUID fence,String code){
        @Override public String toString(){return "ProductionAcceptanceCapture[redacted]";}
    }
    private final Map<UUID,Capture> captures=new LinkedHashMap<>();
    private final Set<UUID> acceptedFences=new HashSet<>();
    private record WorkerFact(UUID delivery,UUID fence,String purpose,WorkerState state) {}
    static final class WorkerObservations {
        private final Set<String> targets;
        private final Map<String,WorkerFact> facts=new HashMap<>();
        WorkerObservations(Set<String> targets){if(targets==null||targets.isEmpty()||targets.size()>2||targets.stream().anyMatch(Objects::isNull))throw new Rejected(503);this.targets=Set.copyOf(targets);}
        synchronized void claimed(String target,UUID delivery,UUID fence,String purpose){if(!targets.contains(target))return;facts.put(target,new WorkerFact(delivery,fence,purpose,WorkerState.CLAIMED));}
        synchronized void state(String target,UUID delivery,UUID fence,WorkerState state){var prior=facts.get(target);if(prior!=null&&prior.delivery().equals(delivery)&&prior.fence().equals(fence))facts.put(target,new WorkerFact(delivery,fence,prior.purpose(),state));}
        synchronized WorkerState get(String target,String purpose){var fact=facts.get(target);return fact==null||!fact.purpose().equals(purpose)?WorkerState.NOT_CLAIMED:fact.state();}
    }
    private final WorkerObservations workerFacts;
    private void claimed(String target,UUID delivery,UUID fence,String purpose){workerFacts.claimed(target,delivery,fence,purpose);}
    private void state(String target,UUID delivery,UUID fence,WorkerState state){workerFacts.state(target,delivery,fence,state);}
    WorkerState workerState(String target,String purpose){return workerFacts.get(target,purpose);}
    void observe(String target,String purpose,ReadObservation observation){if(targets.stream().noneMatch(t->t.username.equals(target)))throw new Rejected(400);observation.facts(()->new ReadFacts(workerState(target,purpose),smtp.health()));}
    private final ProductionProviderAcceptanceEvidence evidence;
    private final List<ProductionProviderAcceptanceEvidence> targets;
    private final ProductionProviderAcceptanceTransport.LocalSmtp smtp;
    private final VerificationDeliveryTransport transport;
    private final VerificationDeliveryWorker worker;
    private final HttpClient reader;
    private final Set<CompletableFuture<?>> pending=ConcurrentHashMap.newKeySet();
    private final URI smsOrigin;
    private final String readToken;
    private final AtomicBoolean closed=new AtomicBoolean();
    ProductionProviderAcceptanceDelivery(Database database,ProductionProviderAcceptanceEvidence evidence,Map<String,String> env) throws Exception {this(database,List.of(evidence),env,null);}
    ProductionProviderAcceptanceDelivery(Database database,List<ProductionProviderAcceptanceEvidence> targets,Map<String,String> env) throws Exception {this(database,targets,env,null);}
    /** Package-private loopback contract-peer seam; never environment selectable. */
    ProductionProviderAcceptanceDelivery(Database database,List<ProductionProviderAcceptanceEvidence> targets,Map<String,String> env,URI contractPeer) throws Exception {
        if(targets==null||targets.isEmpty()||targets.size()>2||targets.stream().anyMatch(Objects::isNull))throw new Rejected(503);
        this.targets=List.copyOf(targets);this.evidence=this.targets.getFirst();
        if(this.targets.stream().map(t->t.username).distinct().count()!=this.targets.size()||this.targets.stream().map(t->t.email).distinct().count()!=this.targets.size()||this.targets.stream().anyMatch(t->!t.issuer.equals(evidence.issuer)))throw new Rejected(503);
        workerFacts=new WorkerObservations(this.targets.stream().map(t->t.username).collect(java.util.stream.Collectors.toUnmodifiableSet()));
        smsOrigin=contractPeer==null?URI.create(ProductionProviderAcceptanceTransport.required(env,"VERIFICATION_SMS_BASE_URL")):contractPeer;
        if(contractPeer==null){if(!URI.create("http://sms-sandbox:8080").equals(smsOrigin))throw new Rejected(503);}
        else if(!"http".equals(smsOrigin.getScheme())||!"127.0.0.1".equals(smsOrigin.getHost())||smsOrigin.getPort()<1||smsOrigin.getRawUserInfo()!=null||smsOrigin.getRawQuery()!=null||smsOrigin.getRawFragment()!=null||!Set.of("","/").contains(smsOrigin.getRawPath()))throw new Rejected(503);
        readToken=ProductionProviderAcceptanceTransport.required(env,"SMS_SANDBOX_READ_TOKEN");
        String sendToken=ProductionProviderAcceptanceTransport.required(env,"VERIFICATION_SMS_SEND_TOKEN");
        if(!readToken.matches("[A-Za-z0-9_-]{32,128}")||!sendToken.matches("[A-Za-z0-9_-]{32,128}")||readToken.equals(sendToken))throw new Rejected(503);
        var mailEnv=new HashMap<>(env);mailEnv.put("LOGIN_NOTIFICATIONS_ENABLED","true");var mail=new EmailConfiguration(mailEnv);
        reader=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).followRedirects(HttpClient.Redirect.NEVER).build();
        ProductionProviderAcceptanceTransport.LocalSmtp found=null;VerificationDeliveryTransport foundTransport=null;
        try{
            // Dedicated fresh sandbox inbox. Never erase or reuse pre-existing captures.
            if(!smsMessages(new Deadline()).isEmpty())throw new Rejected(503);
            found=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword);smtp=found;if(this.targets.size()==1)smtp.recipient(evidence.email);else smtp.recipients(this.targets.stream().map(t->t.email).collect(java.util.stream.Collectors.toUnmodifiableSet()));
            var sender=new MailtrapSmtp(mail,"localhost",smtp.port(),smtp.clientTls.getSocketFactory(),3000);
            foundTransport=new VerificationDeliveryTransport(sender::send,smsOrigin,sendToken,contractPeer!=null);transport=foundTransport;
            String id=ProductionProviderAcceptanceTransport.required(env,"VERIFICATION_KEY_ID");
            byte[] otp=ProductionProviderAcceptanceTransport.key(env,"VERIFICATION_OTP_HMAC_KEY"),encryption=ProductionProviderAcceptanceTransport.key(env,"VERIFICATION_DELIVERY_ENCRYPTION_KEY");
            VerificationCrypto crypto;
            try{crypto=new VerificationCrypto(id,Map.of(id,otp),Map.of(id,encryption));}finally{Arrays.fill(otp,(byte)0);Arrays.fill(encryption,(byte)0);}
            var outbox=new PostgresVerificationStore(database,crypto);
            worker=new VerificationDeliveryWorker(new VerificationDeliveryWorker.Outbox(){
                public Optional<PostgresVerificationStore.DeliveryLease> claim(){return outbox.claimDelivery();}
                public boolean finish(UUID delivery,UUID fence,boolean accepted){
                    boolean finished;
                    try{finished=outbox.finishDelivery(delivery,fence,accepted);}catch(RuntimeException failure){synchronized(ProductionProviderAcceptanceDelivery.this){for(var target:ProductionProviderAcceptanceDelivery.this.targets)state(target.username,delivery,fence,WorkerState.FINISH_REJECTED);}throw failure;}
                    if(finished&&accepted)synchronized(captures){
                        Capture capture=captures.get(delivery);
                        if(capture!=null&&capture.fence.equals(fence))acceptedFences.add(fence);
                    }
                    if(accepted)for(var target:ProductionProviderAcceptanceDelivery.this.targets)state(target.username,delivery,fence,finished?WorkerState.ACCEPTED:WorkerState.FINISH_REJECTED);
                    return finished;
                }
            },crypto,new VerificationDeliveryWorker.Sender(){
                public boolean send(PostgresVerificationStore.DeliveryLease lease,VerificationCrypto.DeliveryPayload payload) throws InterruptedException {
                    if(closed.get())return false;
                    ProductionProviderAcceptanceEvidence selected=null;
                    for(var target:ProductionProviderAcceptanceDelivery.this.targets)if(target.matchesEnrollment(lease.enrollmentId(),new Deadline())){if(selected!=null)throw new Rejected(503);selected=target;}
                    if(selected==null)throw new Rejected(503);
                    claimed(selected.username,lease.deliveryId(),lease.fence(),lease.purpose().name());
                    UUID owner;
                    try{owner=selected.leaseOwner(lease,payload.destination(),new Deadline());}catch(RuntimeException failure){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.BLOCKED);throw failure;}
                    state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.VALIDATED);
                    synchronized(captures){if(captures.size()>=16||captures.values().stream().anyMatch(c->c.metadata.enrollmentId().equals(lease.enrollmentId())&&c.metadata.purpose().equals(lease.purpose().name())&&!c.metadata.deliveryId().equals(lease.deliveryId()))){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.BLOCKED);return false;}}
                    boolean sent;
                    try{sent=transport.send(lease,payload);}catch(RuntimeException failure){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.TRANSPORT_REJECTED);throw failure;}
                    if(!sent){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.TRANSPORT_REJECTED);return false;}
                    state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.TRANSPORT_ACK);
                    try{
                        // Read the received transport message, never return payload.code().
                        String code;
                        if(lease.purpose()==Purpose.REGISTRATION_EMAIL)code=smtp.code(selected.email);
                        else if(lease.purpose()==Purpose.REGISTRATION_PHONE){
                            var messages=smsMessages(new Deadline());
                            if(messages.stream().anyMatch(message->ProductionProviderAcceptanceDelivery.this.targets.stream().noneMatch(t->t.username.equals(message.path("destination").asText()))||!"REGISTRATION_PHONE".equals(message.path("purpose").asText())))throw new Rejected(503);
                            var matching=messages.stream().filter(message->payload.destination().equals(message.path("destination").asText())).toList();
                            if(matching.size()!=1)throw new Rejected(503);
                            var message=matching.getFirst();
                            if(!selected.username.equals(message.path("destination").asText())||!"REGISTRATION_PHONE".equals(message.path("purpose").asText()))throw new Rejected(503);
                            code=ProductionProviderAcceptanceTransport.otp(message.path("text").textValue());
                        }else return false;
                        if(!code.equals(payload.code())||closed.get()){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.RECEIVE_REJECTED);return false;}
                        var metadata=new ProductionProviderAcceptanceEvidence.Delivery(lease.deliveryId(),lease.challengeId(),lease.enrollmentId(),owner,lease.purpose().name(),lease.contactVersion(),payload.destination(),lease.expiresAt());
                        synchronized(captures){if(captures.putIfAbsent(lease.deliveryId(),new Capture(metadata,lease.fence(),code))!=null)return false;}
                        state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.CAPTURED);
                        return true;
                    }catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw interrupted;}
                    catch(Exception unavailable){state(selected.username,lease.deliveryId(),lease.fence(),WorkerState.RECEIVE_REJECTED);return false;}
                }
                public void close(){transport.close();}
            },Clock.systemUTC());
        }catch(Exception failure){if(foundTransport!=null)foundTransport.close();if(found!=null)found.close();reader.shutdownNow();throw new Rejected(503);}
    }
    void tick()throws InterruptedException{worker.tick();}
    void start(){if(closed.get())throw new Rejected(503);worker.start();}
    Map<String,?> read(String purpose,Deadline deadline){return read(evidence.username,purpose,deadline);}
    Map<String,?> read(String username,String purpose,Deadline deadline){
        return read(username,purpose,deadline,new ReadObservation(purpose));
    }
    Map<String,?> read(String username,String purpose,Deadline deadline,ReadObservation observation){
        var selected=targets.stream().filter(t->t.username.equals(username)).findFirst().orElseThrow(()->new Rejected(400));
        if(!Set.of("REGISTRATION_EMAIL","REGISTRATION_PHONE").contains(purpose))throw new Rejected(400);
        observe(username,purpose,observation);
        try{
        while(true){
            deadline.remaining();if(closed.get()){observation.stage(ReadStage.CLOSED);throw new ReadFailure(observation.fail(ReadFailureKind.OTHER));}
            try{
                observation.stage(ReadStage.DB_ACCEPTANCE);
                var current=selected.currentDelivery(purpose,deadline,observation);
                synchronized(captures){
                    observation.stage(ReadStage.CAPTURE);
                    Capture capture=captures.get(current.deliveryId());
                    if(capture==null)throw new Rejected(503);
                    observation.stage(ReadStage.METADATA);if(!capture.metadata.equals(current))throw new Rejected(503);
                    observation.stage(ReadStage.FENCE);if(!acceptedFences.contains(capture.fence))throw new Rejected(503);
                    observation.stage(ReadStage.READY);
                    deadline.remaining();return Map.of("code",capture.code,"challenge_id",current.challengeId().toString());
                }
            }catch(Rejected absent){if(absent.status!=503)throw absent;}
            try{TimeUnit.NANOSECONDS.sleep(Math.min(TimeUnit.MILLISECONDS.toNanos(25),deadline.remaining()));}
            catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new Rejected(503);}
        }
        }catch(ReadFailure failure){throw failure;}
        catch(Rejected failure){if(failure.status!=503)throw failure;throw new ReadFailure(observation.fail(Thread.currentThread().isInterrupted()?ReadFailureKind.INTERRUPTED:ReadFailureKind.DEADLINE));}
        catch(RuntimeException failure){throw new ReadFailure(observation.fail(ReadFailureKind.SQL_OR_UNAVAILABLE));}
    }
    private List<com.fasterxml.jackson.databind.JsonNode> smsMessages(Deadline deadline) throws Exception {
        var bytes=new ProductionProviderAcceptanceTransport.Bytes(65536);
        var request=reader.sendAsync(HttpRequest.newBuilder(smsOrigin.resolve("/api/messages?purpose=REGISTRATION_PHONE"))
            .timeout(Duration.ofNanos(deadline.remaining())).header("Authorization","Bearer "+readToken).GET().build(),ignored->bytes);pending.add(request);byte[] raw=null;
        try{
            var result=request.get(deadline.remaining(),TimeUnit.NANOSECONDS);raw=result.body();
            if(result.statusCode()!=200||!result.headers().firstValue("Content-Type").orElse("").split(";",2)[0].strip().equalsIgnoreCase("application/json"))throw new Rejected(503);
            var array=JSON.readTree(ProductionProviderAcceptanceTransport.strictUtf8(raw));if(array==null||!array.isArray()||array.size()>16)throw new Rejected(503);
            var found=new ArrayList<com.fasterxml.jackson.databind.JsonNode>();
            for(var message:array){
                CodeIntentHttp.exact(message,Set.of("id","destination","text","purpose","createdAt"));
                for(String field:List.of("id","destination","text","purpose"))if(!message.path(field).isTextual())throw new Rejected(503);
                if(!message.path("createdAt").isIntegralNumber()||!message.path("createdAt").canConvertToLong()||message.path("text").textValue().length()>4096)throw new Rejected(503);
                ProductionProviderAcceptanceTransport.uuid(message.path("id").textValue());found.add(message);
            }return found;
        }finally{pending.remove(request);request.cancel(true);bytes.cancel();if(raw!=null)Arrays.fill(raw,(byte)0);}
    }
    @Override public void close(){if(!closed.compareAndSet(false,true))return;pending.forEach(p->p.cancel(true));try{worker.close();}finally{try{smtp.close();}finally{reader.shutdownNow();synchronized(captures){captures.clear();acceptedFences.clear();}}}}
    @Override public String toString(){return "ProductionProviderAcceptanceDelivery[redacted]";}
}
