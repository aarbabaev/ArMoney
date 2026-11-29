package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.NotificationDelivery.Result
import com.arman.bank.authservice.domain.LegacyMigrationOtp.Purpose
import com.sun.net.httpserver.HttpServer
import groovy.json.JsonSlurper
import groovy.json.JsonOutput
import spock.lang.Specification
import java.time.Instant
import java.util.concurrent.atomic.*

/** Actual MailtrapSmtp/legacy migration formatter over verified loopback STARTTLS.
 * Synthetic transport leases do not prove OTP custody, worker fencing or provider delivery.
 * SMS coverage is local HTTP payload parsing only, never the real sandbox or a carrier. */
class ProductionProviderAcceptanceTransportSpec extends Specification {
    static final String ADDRESS='recipient@example.test'
    static final String CODE='314159'
    def configuration(){new EmailConfiguration([LOGIN_NOTIFICATIONS_ENABLED:'true',MAILTRAP_SMTP_USERNAME:'synthetic-local-smtp-user',
        MAILTRAP_SMTP_PASSWORD:'synthetic-local-smtp-password',MAILTRAP_FROM_EMAIL:'sender@example.test'])}
    def lease(Purpose purpose){
        def id=UUID.randomUUID();def envelope=new LegacyMigrationOtpCrypto.Envelope(id,UUID.randomUUID(),UUID.randomUUID(),purpose,'synthetic-binding','synthetic-contact',Instant.now().plusSeconds(60))
        new PostgresLegacyMigrationOtpStore.DeliveryLease(id,UUID.randomUUID(),envelope,null,Instant.now().plusSeconds(30))
    }
    boolean sameReceivedCode(ProductionProviderAcceptanceTransport.LocalSmtp smtp){smtp.code(ADDRESS).equals(CODE)}
    boolean readable(ProductionProviderAcceptanceTransport.LocalSmtp smtp){try{smtp.code(ADDRESS);return true}catch(ProductionProviderAcceptanceController.Rejected ignored){return false}}
    def 'actual migration email transport is accepted by migration-only verified STARTTLS inbox and yields received digits'(){
        given:
        def mail=configuration();def smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword,ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL)
        smtp.recipient(ADDRESS)
        def sender=new MailtrapSmtp(mail,'localhost',smtp.port(),smtp.clientTls.socketFactory,3000)
        def borrowed=new VerificationDeliveryTransport(sender::send,URI.create('http://sms-sandbox:8080'),'s'*32,false)
        def delivery=new LegacyMigrationDeliveryTransport(borrowed)
        when:def accepted=delivery.send(lease(Purpose.EMAIL),new LegacyMigrationOtpCrypto.Payload(ADDRESS,CODE));boolean received=accepted&&sameReceivedCode(smtp)
        then:accepted;received
        cleanup:borrowed?.close();smtp?.close()
    }
    def 'actual SMTP rejects cross-purpose email without returning a captured code #migrationIntoRegistration'(){
        given:
        def mail=configuration();def smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword,
            migrationIntoRegistration?ProductionProviderAcceptanceTransport.OtpPurpose.REGISTRATION:ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL)
        smtp.recipient(ADDRESS)
        def sender=new MailtrapSmtp(mail,'localhost',smtp.port(),smtp.clientTls.socketFactory,3000)
        def borrowed=new VerificationDeliveryTransport(sender::send,URI.create('http://sms-sandbox:8080'),'s'*32,false)
        when:
        boolean accepted
        if(migrationIntoRegistration)accepted=new LegacyMigrationDeliveryTransport(borrowed).send(lease(Purpose.EMAIL),new LegacyMigrationOtpCrypto.Payload(ADDRESS,CODE))
        else{def message=VerificationEmail.render(CODE);accepted=sender.send(ADDRESS,message.subject(),message.text(),message.html())==Result.ACCEPTED}
        boolean captured=readable(smtp)
        then:!accepted;!captured
        cleanup:borrowed?.close();smtp?.close()
        where:migrationIntoRegistration<<[true,false]
    }
    def 'actual migration phone formatter matches only migration-phone parser on local synthetic HTTP payload'(){
        given:
        def captured=new AtomicReference<String>();def purpose=new AtomicReference<String>()
        def server=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
        server.createContext('/api/messages'){exchange->
            def value=new JsonSlurper().parse(exchange.requestBody);captured.set(value.text);purpose.set(value.purpose)
            byte[] reply=JsonOutput.toJson([id:UUID.randomUUID().toString(),createdAt:0,replay:false]).bytes
            exchange.responseHeaders.set('Content-Type','application/json');exchange.sendResponseHeaders(201,reply.length)
            try{exchange.responseBody.write(reply)}finally{exchange.close()}
        };server.start()
        def borrowed=new VerificationDeliveryTransport({recipient,subject,text,html->throw new AssertionError('SMS must not send SMTP')} as VerificationDeliveryTransport.MailSender,
            URI.create('http://127.0.0.1:'+server.address.port),'s'*32,true)
        when:def accepted=new LegacyMigrationDeliveryTransport(borrowed).send(lease(Purpose.PHONE),new LegacyMigrationOtpCrypto.Payload('+971501234567',CODE))
        boolean matches=ProductionProviderAcceptanceTransport.otp(captured.get(),ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_PHONE).equals(CODE)
        then:accepted;matches;purpose.get()=='LEGACY_MIGRATION_PHONE'
        when:ProductionProviderAcceptanceTransport.otp(captured.get())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:ProductionProviderAcceptanceTransport.otp(captured.get(),ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL)
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        cleanup:borrowed?.close();server?.stop(0)
    }
    def 'default registration parser remains exact and migration text cannot cross purposes'(){
        given:def registration=VerificationEmail.render(CODE).text()
        when:boolean matches=ProductionProviderAcceptanceTransport.otp(registration).equals(CODE)
        then:matches
        when:ProductionProviderAcceptanceTransport.otp(registration,ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL)
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:ProductionProviderAcceptanceTransport.otp(registration,ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_PHONE)
        then:thrown(ProductionProviderAcceptanceController.Rejected)
    }
    def 'exact purpose parsers reject invalid or ambiguous digits #purpose #damage'(){
        given:
        def text=purpose==ProductionProviderAcceptanceTransport.OtpPurpose.REGISTRATION?VerificationEmail.render(CODE).text():
            purpose==ProductionProviderAcceptanceTransport.OtpPurpose.MIGRATION_EMAIL?'Your ArMoney account migration email verification code is '+CODE+'. Use it only for your current migration. Do not share this code.':
            'Your ArMoney account migration phone verification code is '+CODE+'. Do not share this code.'
        def damaged=damage=='extra'?text+' Extra':text.replace(CODE,damage)
        when:ProductionProviderAcceptanceTransport.otp(damaged,purpose)
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        where:
        [purpose,damage]<<[ProductionProviderAcceptanceTransport.OtpPurpose.values().toList(),['12345','1234567','12x456','１２３４５６','extra']].combinations()
    }
    def 'migration sender rejects invalid code before invoking SMTP'(){
        given:def calls=new AtomicInteger()
        def borrowed=new VerificationDeliveryTransport({recipient,subject,text,html->calls.incrementAndGet();Result.ACCEPTED} as VerificationDeliveryTransport.MailSender,URI.create('http://sms-sandbox:8080'),'s'*32,false)
        when:def accepted=new LegacyMigrationDeliveryTransport(borrowed).send(lease(Purpose.EMAIL),new LegacyMigrationOtpCrypto.Payload(ADDRESS,'12x456'))
        then:!accepted;calls.get()==0
        cleanup:borrowed?.close()
    }
}
