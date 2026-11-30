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
    static void smtpReply(BufferedReader reader,String expected){
        String line
        do{line=reader.readLine();if(line==null||!line.startsWith(expected))throw new IllegalStateException('Fixture SMTP response rejected')}while(line.length()>3&&line.charAt(3)==45)
    }
    static void smtpCommand(BufferedWriter writer,String command){writer.write(command+'\r\n');writer.flush()}
    boolean failOwnedTlsConnection(ProductionProviderAcceptanceTransport.LocalSmtp smtp,EmailConfiguration mail,boolean afterAck){
        Socket socket=new Socket('localhost',smtp.port())
        try{
            def input=new BufferedReader(new InputStreamReader(socket.inputStream,java.nio.charset.StandardCharsets.US_ASCII))
            def output=new BufferedWriter(new OutputStreamWriter(socket.outputStream,java.nio.charset.StandardCharsets.US_ASCII))
            smtpReply(input,'220');smtpCommand(output,'EHLO localhost');smtpReply(input,'250');smtpCommand(output,'STARTTLS');smtpReply(input,'220')
            socket=smtp.clientTls.socketFactory.createSocket(socket,'localhost',smtp.port(),true)
            def parameters=socket.SSLParameters;parameters.endpointIdentificationAlgorithm='HTTPS';socket.SSLParameters=parameters;socket.startHandshake()
            input=new BufferedReader(new InputStreamReader(socket.inputStream,java.nio.charset.StandardCharsets.US_ASCII))
            output=new BufferedWriter(new OutputStreamWriter(socket.outputStream,java.nio.charset.StandardCharsets.US_ASCII))
            smtpCommand(output,'EHLO localhost');smtpReply(input,'250')
            smtpCommand(output,'AUTH PLAIN '+Base64.encoder.encodeToString(('\u0000'+mail.smtpUsername+'\u0000'+mail.smtpPassword).getBytes(java.nio.charset.StandardCharsets.UTF_8)));smtpReply(input,'235')
            if(afterAck){
                smtpCommand(output,'MAIL FROM:<sender@example.test>');smtpReply(input,'250');smtpCommand(output,'RCPT TO:<'+ADDRESS+'>');smtpReply(input,'250')
                smtpCommand(output,'DATA');smtpReply(input,'354')
                smtpCommand(output,'To: '+ADDRESS+'\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n'+VerificationEmail.render(CODE).text()+'\r\n.')
                smtpReply(input,'250') // Actual remote DATA250 flush occurred before provoking failure.
            }
            smtpCommand(output,'UNSUPPORTED');input.readLine();return true
        }finally{socket.close()}
    }
    def 'sticky SMTP health distinguishes actual verified TLS connection failure before versus after DATA acknowledgement #afterAck'(){
        given:def mail=configuration();def smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword);smtp.recipient(ADDRESS)
        when:boolean protocolCompleted=failOwnedTlsConnection(smtp,mail,afterAck)
        long end=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(1)
        while(smtp.health()==ProductionProviderAcceptanceController.SmtpHealth.HEALTHY&&System.nanoTime()<end)Thread.sleep(5)
        def health=smtp.health();boolean captureUnavailable=!readable(smtp)
        then:protocolCompleted;captureUnavailable
        health==(afterAck?ProductionProviderAcceptanceController.SmtpHealth.FAILED_AFTER_ACK:ProductionProviderAcceptanceController.SmtpHealth.FAILED_BEFORE_ACK)
        when:smtp.close()
        then:smtp.health()==ProductionProviderAcceptanceController.SmtpHealth.CLOSED
        cleanup:smtp?.close()
        where:afterAck<<[false,true]
    }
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
    /** Contract peer deliberately assigns its own message id, as the real sandbox does. */
    static class SmsContractPeer implements AutoCloseable {
        final String sendKey='s'*32,readKey='r'*32
        final UUID messageId=UUID.randomUUID()
        final HttpServer server
        String ackMode='good',readMode='good',messageText
        int posts,gets
        SmsContractPeer(){
            server=HttpServer.create(new InetSocketAddress('127.0.0.1',0),0)
            server.createContext('/api/messages'){exchange->
                try{
                    boolean post=exchange.requestMethod=='POST';String expected=post?sendKey:readKey
                    if(exchange.requestHeaders.getFirst('Authorization')!='Bearer '+expected){exchange.sendResponseHeaders(401,-1);return}
                    Map document;int status
                    if(post){
                        posts++;def input=new JsonSlurper().parse(exchange.requestBody);messageText=input.text
                        if(ackMode=='error'){exchange.sendResponseHeaders(503,-1);return}
                        document=[id:ackMode=='bad-id'?'invalid':ackMode=='conflict'?UUID.randomUUID().toString():messageId.toString(),createdAt:1,replay:posts>1]
                        if(ackMode=='extra')document.extra=true
                        if(ackMode=='bad-replay')document.replay=!(posts>1)
                        status=posts>1?200:201
                    }else{
                        gets++
                        if(readMode=='error'){exchange.sendResponseHeaders(503,-1);return}
                        document=[id:readMode=='wrong-id'?UUID.randomUUID().toString():messageId.toString(),destination:readMode=='wrong-recipient'?'+971521234567':'+971501234567',
                            purpose:readMode=='wrong-purpose'?'REGISTRATION_PHONE':'LEGACY_MIGRATION_PHONE',text:readMode=='wrong-code'?messageText.replace(CODE,'12x456'):messageText,createdAt:1]
                        if(readMode=='extra')document.extra=true
                        status=200
                    }
                    byte[] raw=JsonOutput.toJson(exchange.requestMethod=='POST'?document:[document]).bytes
                    exchange.responseHeaders.set('Content-Type','application/json');exchange.sendResponseHeaders(status,raw.length);exchange.responseBody.write(raw)
                }finally{exchange.close()}
            };server.start()
        }
        URI origin(){URI.create('http://127.0.0.1:'+server.address.port)}
        void close(){server.stop(0)}
        String toString(){'SyntheticSmsContractPeer[redacted]'}
    }
    boolean relaySend(ProductionProviderAcceptanceMigration.SmsReceiptRelay relay,VerificationDeliveryTransport transport,PostgresLegacyMigrationOtpStore.DeliveryLease delivery){
        def payload=new LegacyMigrationOtpCrypto.Payload('+971501234567',CODE)
        relay.begin(delivery,payload)
        try{return new LegacyMigrationDeliveryTransport(transport).send(delivery,payload)}finally{relay.end(delivery.deliveryId())}
    }
    def smsTransport(ProductionProviderAcceptanceMigration.SmsReceiptRelay relay){new VerificationDeliveryTransport({recipient,subject,text,html->throw new AssertionError('Phone delivery must not send SMTP')} as VerificationDeliveryTransport.MailSender,relay.origin(),'s'*32,true)}
    def 'real sender relay binds independent successful ACK id to actual authenticated readback'(){
        given:def peer=new SmsContractPeer();def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def transport=smsTransport(relay);def delivery=lease(Purpose.PHONE);def reader=java.net.http.HttpClient.newHttpClient()
        when:boolean accepted=relaySend(relay,transport,delivery)
        def mapped=relay.messageId(delivery.deliveryId());boolean independent=!mapped.equals(delivery.deliveryId());boolean matchesAck=mapped.equals(peer.messageId)
        boolean received=ProductionProviderAcceptanceMigration.readSmsCode(reader,peer.origin(),peer.readKey,'+971501234567',mapped,new ProductionProviderAcceptanceController.Deadline()).equals(CODE)
        then:accepted;independent;matchesAck;received;peer.posts==1;peer.gets==1
        cleanup:reader?.close();transport?.close();relay?.close();peer?.close()
    }
    def 'relay refuses unsuccessful malformed or conflicting real ACK without fabricating a message mapping #fault'(){
        given:def peer=new SmsContractPeer();peer.ackMode=fault
        def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def transport=smsTransport(relay);def delivery=lease(Purpose.PHONE)
        when:boolean accepted=relaySend(relay,transport,delivery)
        then:!accepted;peer.posts==1
        when:relay.messageId(delivery.deliveryId())
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        cleanup:transport?.close();relay?.close();peer?.close()
        where:fault<<['error','bad-id','extra','bad-replay']
    }
    def 'same delivery cannot replace an already bound ACK id on replay'(){
        given:def peer=new SmsContractPeer();def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def transport=smsTransport(relay);def delivery=lease(Purpose.PHONE)
        assert relaySend(relay,transport,delivery)
        when:peer.ackMode='conflict';boolean replaced=relaySend(relay,transport,delivery)
        boolean originalRetained=relay.messageId(delivery.deliveryId()).equals(peer.messageId)
        then:!replaced;originalRetained;peer.posts==2
        cleanup:transport?.close();relay?.close();peer?.close()
    }
    def 'readback cannot substitute another id recipient purpose or invalid payload #fault'(){
        given:def peer=new SmsContractPeer();def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def transport=smsTransport(relay);def delivery=lease(Purpose.PHONE);def reader=java.net.http.HttpClient.newHttpClient()
        assert relaySend(relay,transport,delivery)
        def mapped=relay.messageId(delivery.deliveryId());peer.readMode=fault
        Class rejectionType=fault=='extra'?com.arman.bank.authservice.domain.LoginProof.Failure:ProductionProviderAcceptanceController.Rejected
        when:ProductionProviderAcceptanceMigration.readSmsCode(reader,peer.origin(),peer.readKey,'+971501234567',mapped,new ProductionProviderAcceptanceController.Deadline())
        then:def rejection=thrown(rejectionType)
        if(fault=='extra')assert rejection.error()==com.arman.bank.authservice.domain.LoginProof.Error.BAD_INPUT
        else assert rejection.status==503
        cleanup:reader?.close();transport?.close();relay?.close();peer?.close()
        where:fault<<['wrong-id','wrong-recipient','wrong-purpose','wrong-code','extra','error']
    }
    def 'relay authenticates before body or route handling and never forwards an arbitrary path'(){
        given:def peer=new SmsContractPeer();def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def client=java.net.http.HttpClient.newHttpClient()
        when:
        def request=java.net.http.HttpRequest.newBuilder(relay.origin().resolve(path)).timeout(java.time.Duration.ofSeconds(3))
        if(authenticated)request.header('Authorization','Bearer '+peer.sendKey)
        def response=client.send(request.POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build(),java.net.http.HttpResponse.BodyHandlers.discarding())
        then:response.statusCode()==status;peer.posts==0
        cleanup:client?.close();relay?.close();peer?.close()
        where:path|authenticated|status
        '/api/messages'|false|401
        '/api/messages?other=1'|true|404
        '/api/messages/other'|true|404
    }
    def 'relay rejects an expired original presend deadline without contacting upstream'(){
        given:def peer=new SmsContractPeer();def relay=new ProductionProviderAcceptanceMigration.SmsReceiptRelay(peer.origin(),peer.sendKey,'+971501234567',true)
        def transport=smsTransport(relay);def original=lease(Purpose.PHONE)
        def expired=new PostgresLegacyMigrationOtpStore.DeliveryLease(original.deliveryId(),original.fence(),original.envelope(),original.encrypted(),Instant.now().minusSeconds(1))
        when:boolean accepted=relaySend(relay,transport,expired)
        then:!accepted;peer.posts==0
        cleanup:transport?.close();relay?.close();peer?.close()
    }

    def 'one admitted native SMTP inbox retains independent received codes for exactly two immutable recipients'(){
        given:def mail=configuration();def smtp=new ProductionProviderAcceptanceTransport.LocalSmtp(mail.smtpUsername,mail.smtpPassword)
        smtp.recipients([ADDRESS,'second@example.test'] as Set)
        def sender=new MailtrapSmtp(mail,'localhost',smtp.port(),smtp.clientTls.socketFactory,3000)
        def message=VerificationEmail.render(CODE)
        when:def first=sender.send(ADDRESS,message.subject(),message.text(),message.html())
        then:first==Result.ACCEPTED
        when:smtp.code('second@example.test')
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:boolean firstRetained=smtp.code(ADDRESS).equals(CODE)
        def second=sender.send('second@example.test',message.subject(),message.text(),message.html());boolean secondBound=smtp.code('second@example.test').equals(CODE)
        then:firstRetained;second==Result.ACCEPTED;secondBound
        when:smtp.recipients([ADDRESS,'other@example.test'] as Set)
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        when:smtp.code('outsider@example.test')
        then:thrown(ProductionProviderAcceptanceController.Rejected)
        cleanup:smtp?.close()
    }

}
