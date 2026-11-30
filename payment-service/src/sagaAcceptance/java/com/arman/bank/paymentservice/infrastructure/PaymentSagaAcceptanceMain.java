package com.arman.bank.paymentservice.infrastructure;

import com.arman.bank.runtime.Database;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;

/** Disposable CI caller of the real adapter. Excluded from all normal application artifacts. */
public final class PaymentSagaAcceptanceMain {
    private PaymentSagaAcceptanceMain() {}

    public static void main(String[] args) throws Exception {
        var env=System.getenv();
        if(!"true".equals(env.get("CI")) || !"true".equals(env.get("ARMONEY_SAGA_ACCEPTANCE_ISOLATED")))
            throw new IllegalStateException("Explicit isolated CI acceptance gates required");
        var options=options(args);
        String phase=required(options,"--phase");
        if(!Set.of("consumed","published").contains(phase)) throw new IllegalArgumentException("Invalid phase");
        var marker=Path.of(required(options,"--marker"));
        if(!marker.isAbsolute() || !marker.equals(marker.normalize())) throw new IllegalArgumentException("Absolute normalized marker required");
        Path release=marker.resolveSibling(marker.getFileName()+".release");
        Path attempted=marker.resolveSibling(marker.getFileName()+".ack-attempted");
        ownedParent(marker);
        requireAbsent(marker); requireAbsent(release); requireAbsent(attempted);
        int hold=bounded(options.getOrDefault("--hold-ms","30000"),1,120000);
        int run=bounded(options.getOrDefault("--max-run-seconds","120"),1,300);
        var config=new SagaConfiguration(env);
        if(!config.configured || config.recoveryFenced) throw new IllegalStateException("Unfenced configured Kafka transport required");
        var selected=new AtomicReference<Boundary>();
        var observer=new KafkaPaymentSaga.Observer() {
            @Override public void afterResultHandled(String topic,int partition,long offset,String hash) {
                boundary(new Boundary("consumed",topic,partition,offset,hash));
            }
            @Override public void afterCommandAcknowledged(String topic,int partition,long offset,String hash) {
                boundary(new Boundary("published",topic,partition,offset,hash));
            }
            @Override public void afterDeliveryAttempt(String topic,int partition,long offset,String hash) {
                var observed=new Boundary("published",topic,partition,offset,hash);
                if(!observed.equals(selected.get())) return;
                try { writeMarker(attempted,observed); }
                catch(Exception failure) { Runtime.getRuntime().halt(73); }
            }
            private void boundary(Boundary current) {
                if(!phase.equals(current.phase()) || !selected.compareAndSet(null,current)) return;
                try {
                    writeMarker(marker,current);
                    UserPrincipal owner=Files.getOwner(marker,LinkOption.NOFOLLOW_LINKS);
                    long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(hold);
                    while(System.nanoTime()<deadline) {
                        if(Files.exists(release,LinkOption.NOFOLLOW_LINKS)) {
                            ownedParent(release);
                            if(!Files.isRegularFile(release,LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(release)
                                    || Files.size(release)!=0 || !owner.equals(Files.getOwner(release,LinkOption.NOFOLLOW_LINKS)))
                                throw new IllegalStateException("Invalid acceptance release file");
                            return; // Only explicit valid release permits the actual pending adapter step.
                        }
                        Thread.sleep(25);
                    }
                    // A missed harness kill must not advance the observed financial delivery boundary.
                    Runtime.getRuntime().halt(70);
                } catch(Exception failure) { Runtime.getRuntime().halt(71); }
            }
        };
        var watchdog=Executors.newSingleThreadScheduledExecutor(r -> {
            var thread=new Thread(r,"payment-saga-acceptance-deadline"); thread.setDaemon(true); return thread;
        });
        watchdog.schedule(() -> Runtime.getRuntime().halt(72),run,TimeUnit.SECONDS);
        try (var db=new Database(required(env,"DB_URL"),required(env,"DB_USER"),required(env,"DB_PASSWORD"));
             var peers=new HttpPaymentPeers(required(env,"USER_BASE_URL"),required(env,"WALLET_BASE_URL"),required(env,"LEDGER_BASE_URL"),required(env,"INTERNAL_AUTH_KEY"));
             var kafka=new KafkaPaymentSaga(new PostgresPaymentSaga(db),peers::lookup,config,observer)) {
            kafka.start();
            for(;;) Thread.sleep(100);
        } finally { watchdog.shutdownNow(); }
    }

    private record Boundary(String phase,String topic,int partition,long offset,String hash) {}

    private static void writeMarker(Path path,Boundary boundary) throws IOException {
        if(!Set.of("consumed","published").contains(boundary.phase())
                || !Set.of(SagaMessages.RESULTS,SagaMessages.COMMANDS).contains(boundary.topic())
                || boundary.partition()<0 || boundary.offset()<0 || boundary.hash()==null || !boundary.hash().matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid acceptance marker metadata");
        long pid=ProcessHandle.current().pid();
        if(pid<=0) throw new IllegalStateException("Invalid acceptance process identity");
        String record="{\"phase\":\""+boundary.phase()+"\",\"topic\":\""+boundary.topic()+"\",\"partition\":"+boundary.partition()
                +",\"offset\":"+boundary.offset()+",\"hash\":\""+boundary.hash()+"\",\"pid\":"+pid+"}\n";
        byte[] bytes=record.getBytes(StandardCharsets.UTF_8);
        if(bytes.length>512) throw new IllegalArgumentException("Acceptance marker exceeds bound");
        ownedParent(path);
        Set<OpenOption> flags=Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS);
        FileChannel output;
        try { output=FileChannel.open(path,flags,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))); }
        catch(UnsupportedOperationException unsupported) { output=FileChannel.open(path,flags); }
        try(var channel=output) {
            var buffer=ByteBuffer.wrap(bytes);
            while(buffer.hasRemaining()) channel.write(buffer);
            channel.force(true);
        }
    }
    private static Map<String,String> options(String[] args) {
        var values=new HashMap<String,String>();
        for(int i=0;i<args.length;i+=2) {
            if(!Set.of("--phase","--marker","--hold-ms","--max-run-seconds").contains(args[i])
                    || i+1>=args.length || values.putIfAbsent(args[i],args[i+1])!=null)
                throw new IllegalArgumentException("Unknown, duplicate or incomplete acceptance argument");
        }
        return values;
    }
    private static int bounded(String value,int min,int max) {
        int n=Integer.parseInt(value);
        if(n<min || n>max) throw new IllegalArgumentException("Acceptance bound exceeded");
        return n;
    }
    private static String required(Map<String,String> values,String name) {
        var value=values.get(name);
        if(value==null || value.isBlank()) throw new IllegalArgumentException("Missing "+name);
        return value;
    }
    private static void requireAbsent(Path file) {
        if(Files.exists(file,LinkOption.NOFOLLOW_LINKS)) throw new IllegalArgumentException("Acceptance control file must not exist at startup");
    }
    private static void ownedParent(Path file) throws IOException {
        Path parent=file.getParent();
        SagaAcceptanceOwnership.requireParent(parent);
    }
}
