package com.arman.bank.authservice.infrastructure;

import com.arman.bank.runtime.Database;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import static com.arman.bank.authservice.infrastructure.ProductionProviderAcceptanceController.*;

/** Separate disposable test launcher. Must never be included in Auth's production distribution. */
public final class ProductionProviderAcceptanceMain {
    private ProductionProviderAcceptanceMain(){}
    static void validate(Map<String,String> env){
        try{validateConfiguration(env);}catch(RuntimeException rejected){throw new Rejected(503);}
    }
    private static void validateConfiguration(Map<String,String> env){
        for(String flag:List.of("CI","PRODUCTION_PROVIDER_ACCEPTANCE_ISOLATED","PRODUCTION_PROVIDER_ACCEPTANCE_FRESH_FIXTURE","PRODUCTION_PROVIDER_ACCEPTANCE_EXCLUSIVE_POLICY_WRITER"))
            if(!"true".equals(env.get(flag)))throw new Rejected(503);
        if(!"false".equals(env.get("AUTH_VERIFICATION_DELIVERY_ENABLED")))throw new Rejected(503);
        for(var expected:Map.of("DB_URL","jdbc:postgresql://auth-db:5432/bank","DB_USER","bank","SSO_ENROLLMENT_STATUS_ORIGIN","http://sso-service:8080","VERIFICATION_SMS_BASE_URL","http://sms-sandbox:8080").entrySet())
            if(!expected.getValue().equals(env.get(expected.getKey())))throw new Rejected(503);
        validateCredentials(env);
        nativeTargets(env);
        String historical=env.getOrDefault("AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED","false");
        if(!Set.of("true","false").contains(historical))throw new Rejected(503);
        if(historical.equals("true")){
            historicalRemainingMillis(env,java.time.Clock.systemUTC());
            if(!"true".equals(env.get("AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED"))||"true".equals(env.get("AUTH_MANAGED_BANKING_ENABLED"))
                ||"true".equals(env.get("AUTH_SSO_CODE_INTENT_STAGE_ENABLED"))||"true".equals(env.get("AUTH_SSO_CODE_INTENT_CONFIRMATION_ENABLED"))||"true".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED")))throw new Rejected(503);
            if(!new HistoricalNoticeConfiguration(env).enabled)throw new Rejected(503);
            return;
        }
        var config=new CodeConfirmationConfiguration(env);if(!config.enabled)throw new Rejected(503);
        String issuer=ProductionProviderAcceptanceTransport.required(env,"SSO_ISSUER");
        if(!config.scopes().managedIssuers().contains(issuer))throw new Rejected(503);
    }
    record NativeTarget(String username,String email){
        NativeTarget{if(username==null||!username.matches("\\+9715[024568][0-9]{7}")||email==null||!EmailConfiguration.validEmail(email)||!email.matches("[a-z0-9._+\\-]+@[a-z0-9.\\-]+\\.(test|invalid)"))throw new Rejected(503);}
        @Override public String toString(){return "NativeFixtureTarget[redacted]";}
    }
    static List<NativeTarget> nativeTargets(Map<String,String> env){
        String enabled=env.getOrDefault("AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_ENABLED","false"),raw=env.get("AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS");
        if(!"true".equals(enabled)&&!"false".equals(enabled))throw new Rejected(503);
        if(enabled.equals("false")){if(env.containsKey("AUTH_PRODUCTION_ACCEPTANCE_NATIVE_COHORT_TARGETS"))throw new Rejected(503);return List.of();}
        if((env.containsKey("AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED")&&!"false".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED")))||(env.containsKey("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED")&&!"false".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED")))||raw==null||raw.getBytes(StandardCharsets.UTF_8).length>1024)throw new Rejected(503);
        try{
            var array=JSON.readTree(raw);if(!array.isArray()||array.size()!=2)throw new Rejected(503);
            var targets=new ArrayList<NativeTarget>();
            for(var value:array){CodeIntentHttp.exact(value,Set.of("username","email"));if(!value.path("username").isTextual()||!value.path("email").isTextual())throw new Rejected(503);targets.add(new NativeTarget(value.path("username").textValue(),value.path("email").textValue()));}
            if(targets.get(0).username().equals(targets.get(1).username())||targets.get(0).email().equals(targets.get(1).email())||!targets.getFirst().username().equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_USERNAME"))||!targets.getFirst().email().equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_EMAIL")))throw new Rejected(503);
            return List.copyOf(targets);
        }catch(Exception rejected){throw new Rejected(503);}
    }
    private static final Set<String> FIXTURE_KEYS=Set.of("AUTH_PRODUCTION_ACCEPTANCE_KEY","AUTH_PRODUCTION_ACCEPTANCE_ADMIN_SECRET");
    private static final Set<String> CSV_RINGS=Set.of("SSO_LOGIN_PROOF_RETENTION_HMAC_PREVIOUS_KEYS","SSO_CODE_INTENT_DETAIL_ENCRYPTION_PREVIOUS_KEYS","AUTH_MANAGED_BANKING_PREVIOUS_KEYS");
    private static final Set<String> JSON_RINGS=Set.of("AUTH_MIGRATION_CUSTODY_ENCRYPTION_KEYS","AUTH_MIGRATION_DIGEST_KEYS","AUTH_MIGRATION_PROOF_KEYS",
        "AUTH_MIGRATION_OTP_HMAC_KEYS","AUTH_MIGRATION_OTP_ENCRYPTION_KEYS","ARMONEY_CODE_INTENT_FIXTURE_LOCAL_MATERIAL","ARMONEY_CODE_INTENT_CODE_HMAC_KEYS");
    /** Pure, bounded startup inventory only. Does not instantiate production configuration or resources. */
    static void validateCredentials(Map<String,String> env){
        var inventory=new LinkedHashMap<String,List<byte[]>>();
        try{
            if(env==null||env.size()>512)throw new Rejected(503);
            int total=0;
            for(String own:FIXTURE_KEYS){String value=env.get(own);LoginProofRoutes.credential(value);}
            for(var entry:env.entrySet()){
                String name=entry.getKey(),value=entry.getValue();if(name==null||value==null)throw new Rejected(503);
                boolean credential=name.contains("KEY")||name.contains("TOKEN")||name.contains("SECRET")||name.contains("PASSWORD")||name.contains("CREDENTIAL")
                    ||name.endsWith("_MATERIAL")||name.endsWith("_MATERIALS")||name.endsWith("_RING")||name.endsWith("_RINGS")||name.endsWith("_KEYRING")||name.equals("MAILTRAP_SMTP_USERNAME");
                if(!credential||value.isEmpty())continue;
                total=Math.addExact(total,value.length());if(total>65536||value.length()>16384)throw new Rejected(503);
                if(name.endsWith("_KEY_ID")||name.endsWith("_KEY_IDS")){
                    String[] ids=value.split(",",-1);if(ids.length>32||(!name.endsWith("_KEY_IDS")&&ids.length!=1))throw new Rejected(503);
                    var seen=new HashSet<String>();for(String id:ids)if(!id.matches("[A-Za-z0-9_-]{1,32}")||!seen.add(id))throw new Rejected(503);
                    continue;
                }
                if(CSV_RINGS.contains(name)){
                    var ids=new HashSet<String>();String[] members=value.split(",",-1);if(members.length>8)throw new Rejected(503);
                    for(String member:members){String[] pair=member.split(":",-1);
                        if(pair.length!=2||!pair[0].matches("[A-Za-z0-9_-]{1,32}")||!ids.add(pair[0]))throw new Rejected(503);
                        addMaterial(inventory,name+":"+pair[0],pair[1],32);
                    }
                }else if(JSON_RINGS.contains(name)){
                    var json=JSON.readTree(value);
                    if(json==null||!json.isObject()||json.size()<1||json.size()>(name.endsWith("_LOCAL_MATERIAL")?64:8))throw new Rejected(503);
                    var fields=json.fields();while(fields.hasNext()){var field=fields.next();
                        if(!field.getKey().matches(name.endsWith("_LOCAL_MATERIAL")?"[A-Za-z0-9._-]{1,64}":"[A-Za-z0-9_-]{1,32}")||!field.getValue().isTextual())throw new Rejected(503);
                        addMaterial(inventory,name+":"+field.getKey(),field.getValue().textValue(),name.endsWith("_LOCAL_MATERIAL")?0:32);
                    }
                }else{
                    // Unknown containers are not treated as an opaque scalar: their contents may hide aliases.
                    if(List.of("_KEYS","_SECRETS","_TOKENS","_PASSWORDS","_CREDENTIALS","_KEYRING","_RING","_RINGS","_MATERIAL","_MATERIALS","_FILE","_FILES").stream().anyMatch(name::endsWith)
                        ||value.startsWith("{")||value.startsWith("[")||value.indexOf(',')>=0||value.indexOf(';')>=0
                        ||value.matches("[A-Za-z0-9_-]{1,32}:[A-Za-z0-9_+/=-]+"))throw new Rejected(503);
                    addMaterial(inventory,name,value,-1);
                }
            }
            for(String own:FIXTURE_KEYS){var forms=inventory.get(own);if(forms==null)throw new Rejected(503);
                for(var other:inventory.entrySet())if(!other.getKey().equals(own))for(byte[] a:forms)for(byte[] b:other.getValue())
                    if(MessageDigest.isEqual(a,b))throw new Rejected(503);
            }
        }catch(Exception rejected){throw new Rejected(503);}
        finally{inventory.values().forEach(forms->forms.forEach(bytes->Arrays.fill(bytes,(byte)0)));}
    }
    private static void addMaterial(Map<String,List<byte[]>> inventory,String name,String value,int binarySize){
        if(inventory.size()>=256||value==null||value.isEmpty()||value.length()>(binarySize==0?8192:2048)||value.codePoints().anyMatch(c->c<33||c>126))throw new Rejected(503);
        var forms=new ArrayList<byte[]>();byte[] raw=value.getBytes(StandardCharsets.UTF_8);forms.add(raw);byte[] decoded=null;
        for(var decoder:List.of(Base64.getDecoder(),Base64.getUrlDecoder()))try{
            byte[] candidate=decoder.decode(value);
            boolean canonical=List.of(Base64.getEncoder().encodeToString(candidate),Base64.getEncoder().withoutPadding().encodeToString(candidate),
                Base64.getUrlEncoder().encodeToString(candidate),Base64.getUrlEncoder().withoutPadding().encodeToString(candidate)).contains(value);
            if(canonical&&decoded==null)decoded=candidate;else Arrays.fill(candidate,(byte)0);
        }catch(IllegalArgumentException notEncoded){/* Ordinary opaque credential, still compared as raw bytes. */}
        if(decoded!=null)forms.add(decoded);
        if(binarySize>=0&&(decoded==null||decoded.length<1||decoded.length>4096||(binarySize>0&&decoded.length!=binarySize))){forms.forEach(bytes->Arrays.fill(bytes,(byte)0));throw new Rejected(503);}
        inventory.put(name,forms);
    }
    public static void main(String[] args) throws Exception {
        Map<String,String> env=Map.copyOf(System.getenv());validate(env);
        if("true".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_NOTICE_ENABLED"))){runHistorical(env);return;}
        if("true".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED"))){runMigration(env);return;}
        if(env.containsKey("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED")&&!"false".equals(env.get("AUTH_PRODUCTION_ACCEPTANCE_MIGRATION_ENABLED")))throw new Rejected(503);
        Database database=null;ProductionProviderAcceptancePolicy policy=null;ProductionProviderAcceptanceDelivery delivery=null;ProductionProviderAcceptanceController controller=null;
        var stop=new CountDownLatch(1);var closed=new AtomicBoolean();
        var lifetime=Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon(true).name("production-acceptance-lifetime").factory());
        try{
            database=new Database(env.get("DB_URL"),env.get("DB_USER"),ProductionProviderAcceptanceTransport.required(env,"DB_PASSWORD"));
            var declared=nativeTargets(env);var evidenceTargets=new ArrayList<ProductionProviderAcceptanceEvidence>();
            if(declared.isEmpty())evidenceTargets.add(new ProductionProviderAcceptanceEvidence(database,env.get("SSO_ISSUER"),ProductionProviderAcceptanceTransport.required(env,"AUTH_PRODUCTION_ACCEPTANCE_USERNAME"),ProductionProviderAcceptanceTransport.required(env,"AUTH_PRODUCTION_ACCEPTANCE_EMAIL")));
            else for(var target:declared)evidenceTargets.add(new ProductionProviderAcceptanceEvidence(database,env.get("SSO_ISSUER"),target.username(),target.email()));
            var evidence=evidenceTargets.getFirst();
            evidence.requireFresh(new Deadline()); // Before worker, listener or any policy mutation.
            var admin=new ProductionProviderAcceptancePolicy.AdminPeer(URI.create("http://sso-service:8080"),env.get("AUTH_PRODUCTION_ACCEPTANCE_ADMIN_SECRET"));
            try{policy=new ProductionProviderAcceptancePolicy(admin,new Deadline());}catch(Exception failure){admin.close();throw failure;}
            delivery=new ProductionProviderAcceptanceDelivery(database,evidenceTargets,env);
            var boundDelivery=delivery;var boundPolicy=policy;
            var scopedOperations=new LinkedHashMap<String,Operations>();
            for(var target:evidenceTargets)scopedOperations.put(target.username,new Operations(){
                public void observeDelivery(String purpose,ReadObservation observation){boundDelivery.observe(target.username,purpose,observation);}
                public Map<String,?> delivery(String purpose,Deadline deadline){return boundDelivery.read(target.username,purpose,deadline);}
                public Map<String,?> delivery(String purpose,Deadline deadline,ReadObservation observation){return boundDelivery.read(target.username,purpose,deadline,observation);}
                public Map<String,?> outcomes(Deadline deadline){return target.outcomes(deadline);}
                public Map<String,?> notices(Deadline deadline){return target.loginNotices(deadline);}
                public void removePolicy(Deadline deadline)throws Exception{boundPolicy.remove(deadline);}
                public void restorePolicy(Deadline deadline)throws Exception{boundPolicy.restore(deadline);}
            });
            controller=new ProductionProviderAcceptanceController(env.get("AUTH_PRODUCTION_ACCEPTANCE_KEY"),evidence.username,scopedOperations.get(evidence.username),scopedOperations);
            String noticeEvidence=env.getOrDefault("AUTH_PRODUCTION_ACCEPTANCE_LOGIN_NOTICE_EVIDENCE_ENABLED","false");
            if(!Set.of("true","false").contains(noticeEvidence))throw new Rejected(503);
            if(noticeEvidence.equals("true"))controller.enableLoginNoticeEvidence();
            var boundController=controller;var boundDatabase=database;
            Runnable cleanup=()->{
                if(!closed.compareAndSet(false,true))return;
                try{boundController.close();}finally{try{boundDelivery.close();}finally{try{boundPolicy.close();}finally{boundDatabase.close();stop.countDown();}}}
            };
            Runtime.getRuntime().addShutdownHook(new Thread(cleanup,"production-acceptance-shutdown"));
            delivery.start();controller.start("0.0.0.0",8092);
            lifetime.schedule(cleanup,10,TimeUnit.MINUTES);stop.await();
        }catch(Exception failure){
            // Only fixed diagnostic class/message leaves this launcher; never provider/SQL/request content.
            throw new Rejected(503);
        }finally{
            lifetime.shutdownNow();if(controller!=null)controller.close();if(delivery!=null)delivery.close();if(policy!=null)policy.close();if(database!=null)database.close();
        }
    }
    private static void runMigration(Map<String,String> env) throws Exception {
        var stop=new CountDownLatch(1);var closed=new AtomicBoolean();
        var lifetime=Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon(true).name("migration-acceptance-lifetime").factory());
        try(var database=new Database(env.get("DB_URL"),env.get("DB_USER"),ProductionProviderAcceptanceTransport.required(env,"DB_PASSWORD"));
            var migration=new ProductionProviderAcceptanceMigration.Binding(database,env);
            var controller=new ProductionProviderAcceptanceController(env.get("AUTH_PRODUCTION_ACCEPTANCE_KEY"),env.get("AUTH_PRODUCTION_ACCEPTANCE_USERNAME"),(MigrationOperations)migration)){
            Runnable cleanup=()->{if(!closed.compareAndSet(false,true))return;try{controller.close();}finally{try{migration.close();}finally{stop.countDown();}}};
            Runtime.getRuntime().addShutdownHook(new Thread(cleanup,"migration-acceptance-shutdown"));
            controller.start("0.0.0.0",8092);lifetime.schedule(cleanup,10,TimeUnit.MINUTES);stop.await();
        }catch(Exception failure){throw new Rejected(503);}finally{lifetime.shutdownNow();}
    }
    private static void runHistorical(Map<String,String> env)throws Exception{
        long monotonicEnd=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(historicalRemainingMillis(env,java.time.Clock.systemUTC()));
        var stop=new CountDownLatch(1);var closed=new AtomicBoolean();
        var lifetime=Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon(true).name("historical-acceptance-lifetime").factory());
        try(var database=new Database(env.get("DB_URL"),env.get("DB_USER"),ProductionProviderAcceptanceTransport.required(env,"DB_PASSWORD"))){
            var evidence=new ProductionProviderAcceptanceHistorical(database,ProductionProviderAcceptanceTransport.required(env,"SSO_ISSUER"));
            var disabled=new Operations(){public Map<String,?> delivery(String p,Deadline d){throw new Rejected(503);}public Map<String,?> outcomes(Deadline d){throw new Rejected(503);}public void removePolicy(Deadline d){throw new Rejected(503);}public void restorePolicy(Deadline d){throw new Rejected(503);}};
            try(var controller=new ProductionProviderAcceptanceController(env.get("AUTH_PRODUCTION_ACCEPTANCE_KEY"),env.get("AUTH_PRODUCTION_ACCEPTANCE_USERNAME"),disabled)){
                java.util.function.BooleanSupplier phaseOpen=()->{
                    try{return System.nanoTime()<monotonicEnd&&historicalRemainingMillis(env,java.time.Clock.systemUTC())>0;}catch(Rejected expired){return false;}
                };
                controller.enableHistoricalEvidence(evidence,phaseOpen);
                Runnable cleanup=()->{if(!closed.compareAndSet(false,true))return;try{controller.close();}finally{stop.countDown();}};
                Runtime.getRuntime().addShutdownHook(new Thread(cleanup,"historical-acceptance-shutdown"));
                if(!phaseOpen.getAsBoolean())throw new Rejected(503);
                controller.start("0.0.0.0",8092);
                long left=Math.min(monotonicEnd-System.nanoTime(),TimeUnit.MILLISECONDS.toNanos(historicalRemainingMillis(env,java.time.Clock.systemUTC())));
                if(left<=0)throw new Rejected(503);
                lifetime.schedule(cleanup,left,TimeUnit.NANOSECONDS);stop.await();
            }
        }catch(Exception failed){throw new Rejected(503);}finally{lifetime.shutdownNow();}
    }
    static long historicalRemainingMillis(Map<String,String> env,java.time.Clock clock){
        String raw=env.get("AUTH_PRODUCTION_ACCEPTANCE_HISTORICAL_PHASE_STARTED_EPOCH_MS");
        if(raw==null||!raw.matches("[1-9][0-9]{12}"))throw new Rejected(503);
        try{
            long start=Long.parseLong(raw),now=clock.millis(),remaining=Math.addExact(start,1_200_000L)-now;
            if(start>now||remaining<=0||remaining>1_200_000L)throw new Rejected(503);
            return remaining;
        }catch(RuntimeException invalid){throw new Rejected(503);}
    }
}
