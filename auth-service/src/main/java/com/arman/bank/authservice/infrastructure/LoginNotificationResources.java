package com.arman.bank.authservice.infrastructure;
import com.arman.bank.runtime.Database;
import java.util.*;
/** Default-off resource ownership. SMTP/profile HTTP never run during construction or capture. */
public final class LoginNotificationResources implements AutoCloseable {
    private final HttpLoginNotificationProfiles profiles;private final LoginNotificationWorker worker;private boolean closed;
    private final GrpcHistoricalNoticeContacts contacts;private final PostgresHistoricalLoginNoticeIntents historical;
    private LoginNotificationResources(HttpLoginNotificationProfiles profiles,LoginNotificationWorker worker){this(profiles,worker,null,null);}
    private LoginNotificationResources(HttpLoginNotificationProfiles profiles,LoginNotificationWorker worker,GrpcHistoricalNoticeContacts contacts,PostgresHistoricalLoginNoticeIntents historical){this.profiles=profiles;this.worker=worker;this.contacts=contacts;this.historical=historical;}
    public static Optional<LoginNotificationResources> open(Database database,LoginNotificationConfiguration config,ManagedBankingKeys keys,LegacyMigrationManagedProofCrypto migration){
        Objects.requireNonNull(config);if(!config.enabled)return Optional.empty();
        var profiles=config.outbound.selected()?new HttpLoginNotificationProfiles(config.users,config.serviceKey,config.outbound):new HttpLoginNotificationProfiles(config.users,config.serviceKey);
        try{var smtp=new MailtrapSmtp(config.email);var outbox=new PostgresLoginNotificationOutbox(database,keys,migration);
            var worker=new LoginNotificationWorker(outbox,profiles,claim->{var email=LoginEmail.render(claim.occurredAt(),claim.displayName());return smtp.send(claim.recipient(),email.subject(),email.text(),email.html());});
            return Optional.of(new LoginNotificationResources(profiles,worker));
        }catch(RuntimeException|Error failure){profiles.close();throw failure;}
    }
    public static Optional<LoginNotificationResources> openHistorical(Database database,HistoricalNoticeConfiguration settings){
        if(!settings.enabled)return Optional.empty();var config=settings.delivery;
        var profiles=new HttpLoginNotificationProfiles(config.users,config.serviceKey,config.outbound);
        GrpcHistoricalNoticeContacts contacts=null;
        try{
            contacts=new GrpcHistoricalNoticeContacts(settings);var intents=new PostgresHistoricalLoginNoticeIntents(database,settings);var smtp=new MailtrapSmtp(config.email);
            var worker=LoginNotificationWorker.historical(intents,contacts,profiles,prepared->{var claim=prepared.claim();var email=LoginEmail.render(claim.occurredAt(),claim.displayName());return intents.send(prepared,admitted->smtp.send(admitted.recipient(),email.subject(),email.text(),email.html()));});
            return Optional.of(new LoginNotificationResources(profiles,worker,contacts,intents));
        }catch(RuntimeException|Error failure){try{if(contacts!=null)contacts.close();}finally{profiles.close();}throw failure;}
    }
    public PostgresHistoricalLoginNoticeIntents historicalIntents(){if(historical==null)throw new IllegalStateException("Historical notice resources absent");return historical;}
    public synchronized void start(){if(closed)throw new IllegalStateException("Notice resources closed");worker.start();}
    @Override public synchronized void close(){if(closed)return;closed=true;try{worker.close();}finally{try{if(contacts!=null)contacts.close();}finally{profiles.close();}}}
}
