package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.application.*;
import com.arman.bank.authservice.domain.CodeConfirmation;
import com.arman.bank.runtime.Database;
import io.javalin.Javalin;
import javax.net.ssl.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.Instant;
import java.util.*;

/** Test-only loopback child, real service/store/worker/SMTP; synthetic trusted provider facts.
 * Deliberately not AuthMain or provider acceptance. Never included in installDist. */
public final class LoginNotificationProcessFixture {
    public static void main(String[] args) throws Exception {
        var e=System.getenv();
        var db=new Database(e.get("DB_URL"),e.get("DB_USER"),e.get("DB_PASSWORD"));
        byte[] key=new byte[32];Arrays.fill(key,(byte)81);
        var keys=new ManagedBankingKeys("bank-v1",Map.of("bank-v1",Base64.getEncoder().encodeToString(key)));
        ManagedBankingService.PairScope scope=(issuer,client)->issuer.equals("https://issuer.example/realm")&&client.equals("armoney-web");
        CodeConfirmationObservations observations=(binding,start)->{
            var now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);return new CodeConfirmation.Facts(binding,"+971501234567","fixture@example.test","+971501234567",true,true,true,now,now.plusSeconds(5));
        };
        var service=new ManagedBankingService(true,new PostgresManagedBankingStore(db,keys,scope,"fixture-auth",null,null,true),observations,scope);
        var trust=KeyStore.getInstance("PKCS12");
        try(var input=Files.newInputStream(Path.of(e.get("FIXTURE_TRUST")))){trust.load(input,"synthetic-password".toCharArray());}
        var tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(trust);
        var tls=SSLContext.getInstance("TLS");tls.init(null,tm.getTrustManagers(),null);
        var config=new EmailConfiguration(Map.of("LOGIN_NOTIFICATIONS_ENABLED","true","MAILTRAP_SMTP_USERNAME","synthetic-user","MAILTRAP_SMTP_PASSWORD","synthetic-password","MAILTRAP_FROM_EMAIL","bank@example.test"));
        var smtp=new MailtrapSmtp(config,"localhost",Integer.parseInt(e.get("FIXTURE_SMTP_PORT")),tls.getSocketFactory(),15000);
        var worker=new LoginNotificationWorker(new PostgresLoginNotificationOutbox(db,keys,null),owner->"Synthetic Owner",claim->{var email=LoginEmail.render(claim.occurredAt(),claim.displayName());return smtp.send(claim.recipient(),email.subject(),email.text(),email.html());});
        var context=new SsoTokens.TokenContext(SsoTokens.Metadata.present("armoney-web"),SsoTokens.Metadata.present("user-session"),SsoTokens.Metadata.present(Instant.parse(e.get("FIXTURE_ISSUED"))),SsoTokens.Metadata.present(Instant.parse(e.get("FIXTURE_EXPIRES"))),SsoTokens.Metadata.present(new SsoTokens.ProofClaims("interactive",UUID.fromString(e.get("FIXTURE_EVENT")),false)));
        var principal=new SsoTokens.Principal("https://issuer.example/realm","new-subject","+971501234567","fixture@example.test",true,true,context);
        var session=new java.util.concurrent.atomic.AtomicReference<String>();
        var app=Javalin.create(c->{
            c.routes.get("/ready",ctx->ctx.status(200));
            c.routes.post("/login",ctx->{try{session.set(service.exchange("synthetic.child.login",principal).accessToken());ctx.status(200);}catch(RuntimeException rejected){
                ctx.header("X-Fixture-Failure",rejected instanceof com.arman.bank.authservice.domain.LoginProof.Failure failure?failure.error().name():rejected instanceof AuthFailure failure?failure.kind().name():"OTHER");ctx.status(401);
            }});
            c.routes.post("/replay",ctx->{try{service.exchange("synthetic.child.replay",principal);ctx.status(200);}catch(RuntimeException rejected){ctx.status(401);}});
            c.routes.post("/negative/{mode}",ctx->{
                var mode=ctx.pathParam("mode");
                var changed=new SsoTokens.TokenContext(context.clientId(),SsoTokens.Metadata.present(mode.equals("wrong-session")?"wrong-session":"user-session"),context.issuedAt(),context.expiresAt(),
                    mode.equals("missing-proof")?SsoTokens.Metadata.absent():SsoTokens.Metadata.present(new SsoTokens.ProofClaims(mode.equals("refresh")?"refresh":"interactive",UUID.fromString(e.get("FIXTURE_EVENT")),false)));
                var rejectedPrincipal=new SsoTokens.Principal(principal.issuer(),principal.subject(),principal.phoneNumber(),principal.email(),true,!mode.equals("unknown-email"),changed);
                try{service.exchange("synthetic.child.negative",rejectedPrincipal);ctx.status(200);}catch(RuntimeException rejected){ctx.status(401);}
            });
            c.routes.post("/validate",ctx->{try{service.validate("Bearer "+session.get());ctx.status(200);}catch(RuntimeException rejected){ctx.status(401);}});
        }).start("127.0.0.1",Integer.parseInt(e.get("PORT")));
        Runtime.getRuntime().addShutdownHook(new Thread(()->{try{app.stop();}finally{try{worker.close();}finally{db.close();}}}));
        worker.start();
    }
}
