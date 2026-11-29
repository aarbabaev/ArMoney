package com.arman.bank.authservice.infrastructure;
import com.arman.bank.authservice.application.LoginNotificationProfiles;
import com.arman.bank.authservice.application.NotificationDelivery.Result;
import java.util.Objects;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
/** One owned scheduler, one claim/send in flight; durable fenced recovery survives process restart. */
public final class LoginNotificationWorker implements AutoCloseable {
    @FunctionalInterface interface Sender {Result send(PostgresLoginNotificationOutbox.Claim claim)throws InterruptedException;}
    private final PostgresLoginNotificationOutbox outbox;private final LoginNotificationProfiles profiles;private final Sender sender;
    @FunctionalInterface interface HistoricalSender {Result send(PostgresHistoricalLoginNoticeIntents.Prepared prepared)throws InterruptedException;}
    private HistoricalSender historicalSender;
    private final PostgresHistoricalLoginNoticeIntents historical;private final com.arman.bank.authservice.application.HistoricalNoticeContacts contacts;
    private final AtomicBoolean active=new AtomicBoolean();private volatile boolean closed;private ScheduledExecutorService executor;
    LoginNotificationWorker(PostgresLoginNotificationOutbox outbox,LoginNotificationProfiles profiles,Sender sender){this.outbox=Objects.requireNonNull(outbox);this.profiles=Objects.requireNonNull(profiles);this.sender=Objects.requireNonNull(sender);historical=null;contacts=null;}
    LoginNotificationWorker(PostgresHistoricalLoginNoticeIntents historical,com.arman.bank.authservice.application.HistoricalNoticeContacts contacts,LoginNotificationProfiles profiles,Sender sender){outbox=null;this.historical=Objects.requireNonNull(historical);this.contacts=Objects.requireNonNull(contacts);this.profiles=Objects.requireNonNull(profiles);this.sender=Objects.requireNonNull(sender);historicalSender=prepared->historical.send(prepared,sender);}
    static LoginNotificationWorker historical(PostgresHistoricalLoginNoticeIntents historical,com.arman.bank.authservice.application.HistoricalNoticeContacts contacts,LoginNotificationProfiles profiles,HistoricalSender sender){
        var worker=new LoginNotificationWorker(historical,contacts,profiles,claim->{throw new IllegalStateException("Historical sender unavailable");});worker.historicalSender=Objects.requireNonNull(sender);return worker;
    }
    synchronized void start(){if(closed||executor!=null)throw new IllegalStateException("Notice worker unavailable");executor=Executors.newSingleThreadScheduledExecutor(r->{var thread=new Thread(r,"login-notification-delivery");thread.setDaemon(true);return thread;});executor.scheduleWithFixedDelay(this::tick,1,2,TimeUnit.SECONDS);}
    void tick(){
        if(closed||!active.compareAndSet(false,true))return;
        if(historical!=null){try{historicalTick();}finally{active.set(false);}return;}
        PostgresLoginNotificationOutbox.Claim claim=null;
        try{
            if(Thread.currentThread().isInterrupted())return;
            claim=outbox.claim().orElse(null);if(claim==null)return;
            String name=claim.profileFrozen()?claim.displayName():profiles.displayName(claim.owner());
            if(closed||Thread.currentThread().isInterrupted())return;
            var prepared=outbox.prepareSend(claim,name);if(prepared.isEmpty())return;
            if(closed||Thread.currentThread().isInterrupted())return;
            outbox.finish(prepared.get(),sender.send(prepared.get()));
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
        catch(RuntimeException unavailable){if(claim!=null)try{outbox.finish(claim,Result.TRANSIENT_FAILURE);}catch(RuntimeException ignored){/* Original lease remains recoverable. */}}
        finally{active.set(false);}
    }
    private void historicalTick(){
        PostgresHistoricalLoginNoticeIntents.Pending pending=null;PostgresLoginNotificationOutbox.Claim claim=null;
        try{
            if(Thread.currentThread().isInterrupted())return;
            pending=historical.claim().orElse(null);if(pending==null)return;
            // Presentation lookup precedes the fresh authority observation, keeping its lease short.
            String name=profiles.displayName(pending.owner());if(closed||Thread.currentThread().isInterrupted())return;
            var observation=contacts.observe(pending.query(),java.time.Duration.ofSeconds(4));
            if(closed||Thread.currentThread().isInterrupted())return;
            var prepared=historical.prepareDelivery(pending,observation,name).orElse(null);if(prepared==null)return;claim=prepared.claim();
            if(closed||Thread.currentThread().isInterrupted())return;
            historical.finish(pending,claim,historicalSender.send(prepared));
        }catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
        catch(RuntimeException unavailable){if(pending!=null)try{
            // Contact/key/encryption failures consume no SMTP attempt. A post-send exception is ambiguous.
            if(claim==null)historical.retry(pending);else historical.finish(pending,claim,Result.TRANSIENT_FAILURE);
        }catch(RuntimeException ignored){/* Fenced original lease remains recoverable. */}}
    }
    @Override public synchronized void close(){if(closed)return;closed=true;if(executor!=null){executor.shutdownNow();try{if(!executor.awaitTermination(20,TimeUnit.SECONDS))throw new IllegalStateException("Notice worker termination unverified");}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}}}
}
