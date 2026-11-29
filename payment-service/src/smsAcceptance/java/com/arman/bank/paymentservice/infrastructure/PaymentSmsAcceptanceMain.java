package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.paymentservice.application.*;
import com.arman.bank.paymentservice.domain.*;
import com.arman.bank.runtime.Database;
import com.arman.bank.runtime.InternalHttp;
import java.util.*;
import java.util.concurrent.*;

/** Disposable CI launcher only. Never supplies or fabricates a financial outcome. */
public final class PaymentSmsAcceptanceMain {
    private PaymentSmsAcceptanceMain() {}
    private static final String FIXTURE_DATABASE="jdbc:postgresql://sms-payment-db:5432/sms_acceptance";
    private static final String FIXTURE_USER="sms_acceptance";

    public static void main(String[] args) throws Exception {
        var env=System.getenv();
        if(!"true".equals(env.get("CI")) || !"true".equals(env.get("ARMONEY_SMS_ACCEPTANCE_ISOLATED"))
                || !FIXTURE_DATABASE.equals(env.get("DB_URL")) || !FIXTURE_USER.equals(env.get("DB_USER")))
            throw new IllegalStateException("Explicit isolated SMS CI database gates required");
        if(args.length==0) throw new IllegalArgumentException("Acceptance command required");
        String command=args[0];
        Set<String> allowed=switch(command) {
            case "submit" -> Set.of("--requester","--recipient","--source-wallet","--recipient-phone","--amount","--key");
            case "status" -> Set.of("--requester","--payment");
            case "sms-run" -> Set.of("--max-run-seconds");
            case "payment-tick","sms-tick" -> Set.of();
            default -> throw new IllegalArgumentException("Unknown acceptance command");
        };
        var options=options(args,allowed);
        int run=command.equals("sms-run") ? bounded(options.getOrDefault("--max-run-seconds","30"),1,180) : 0;
        var watchdog=Executors.newSingleThreadScheduledExecutor(r -> {
            var thread=new Thread(r,"sms-acceptance-deadline");thread.setDaemon(true);return thread;
        });
        // All commands, including unavailable dependencies and resource shutdown, have a hard bound.
        watchdog.schedule(() -> Runtime.getRuntime().halt(72),190,TimeUnit.SECONDS);
        try(var db=new Database(FIXTURE_DATABASE,FIXTURE_USER,required(env,"DB_PASSWORD"))) {
            var payments=new PostgresPayments(db);
            switch(command) {
                case "submit","payment-tick" -> {
                    try(var peers=new HttpPaymentPeers(required(env,"USER_BASE_URL"),required(env,"WALLET_BASE_URL"),
                            required(env,"LEDGER_BASE_URL"),required(env,"INTERNAL_AUTH_KEY"))) {
                        if(command.equals("submit")) {
                            long amount=Long.parseLong(required(options,"--amount"));
                            var request=new PaymentRequest(uuid(options,"--source-wallet"),uuid(options,"--recipient"),
                                required(options,"--recipient-phone"),"AED",amount);
                            var p=new PaymentService(payments,peers).submit(uuid(options,"--requester"),required(options,"--key"),request);
                            output(Map.of("payment_id",p.id().toString(),"paymentstatus",p.status()));
                        } else {
                            // Only actual Ledger HTTP confirmation can advance terminal state.
                            try(var worker=new PaymentWorker(payments,peers)) {worker.tick();}
                            output(Map.of("command","payment-tick","finished",true));
                        }
                    }
                }
                case "sms-tick","sms-run" -> {
                    var configuration=new SmsConfiguration(env);
                    if(!configuration.enabled) throw new IllegalStateException("SMS acceptance requires enabled local sandbox transport");
                    try(var delivery=new LocalSmsDelivery(configuration);
                        var worker=new SmsWorker(new PostgresSmsOutbox(db),delivery)) {
                        int ticks=0;
                        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(run);
                        do {
                            worker.tick();ticks++;
                            if(!command.equals("sms-run") || System.nanoTime()>=deadline) break;
                            Thread.sleep(250);
                        } while(System.nanoTime()<deadline);
                        output(Map.of("command",command,"ticks",ticks));
                    }
                }
                case "status" -> {
                    UUID requester=uuid(options,"--requester"),id=uuid(options,"--payment");
                    var payment=payments.visible(requester,id).orElseThrow(() -> new IllegalArgumentException("Fixture payment not found"));
                    // Returned evidence contains no phone, digest, contact version, message body or credential.
                    var evidence=db.transaction(sql -> {
                        var sms=sql.fetch("select type,status,attempts,error_code from sms_outbox where payment_id=? order by type limit 3",id)
                            .map(row -> {
                                var record=new LinkedHashMap<String,Object>();
                                record.put("type",row.get("type",String.class));
                                record.put("status",row.get("status",String.class));
                                record.put("attempts",row.get("attempts",Integer.class));
                                String code=row.get("error_code",String.class);
                                record.put("error_code",code==null?null:(code.matches("[a-z_]{1,40}")?code:"invalid_code"));
                                return record;
                            });
                        return Map.of("paymentstatus",payment.status(),"outbox",sms);
                    });
                    output(evidence);
                }
                default -> throw new IllegalArgumentException("Unknown acceptance command");
            }
        } finally {watchdog.shutdownNow();}
    }
    private static void output(Object value) throws Exception {System.out.println(InternalHttp.JSON.writeValueAsString(value));}
    private static Map<String,String> options(String[] args,Set<String> allowed) {
        var values=new HashMap<String,String>();
        for(int i=1;i<args.length;i+=2) {
            if(!allowed.contains(args[i]) || i+1>=args.length || values.putIfAbsent(args[i],args[i+1])!=null)
                throw new IllegalArgumentException("Unknown, duplicate or incomplete acceptance argument");
        }
        return values;
    }
    private static String required(Map<String,String> values,String name) {
        String value=values.get(name);
        if(value==null || value.isBlank()) throw new IllegalArgumentException("Required acceptance setting missing");
        return value;
    }
    private static UUID uuid(Map<String,String> values,String name) {
        String value=required(values,name);
        UUID id=UUID.fromString(value);
        if(!id.toString().equals(value)) throw new IllegalArgumentException("Canonical acceptance UUID required");
        return id;
    }
    private static int bounded(String value,int min,int max) {
        int n=Integer.parseInt(value);
        if(n<min || n>max) throw new IllegalArgumentException("Acceptance bound exceeded");
        return n;
    }
}
