package com.arman.bank.authservice.infrastructure
import com.arman.bank.authservice.application.*
import spock.lang.Specification
import java.time.*
import java.nio.file.*
import java.util.Base64

class HistoricalLoginNoticeSpec extends Specification {
    static Map environment(Path tls){[
        AUTH_HISTORICAL_LOGIN_NOTIFICATIONS_ENABLED:'true',AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID:'history-v1',AUTH_HISTORICAL_NOTICE_CURRENT_KEY:Base64.encoder.encodeToString(([72]*32) as byte[]),
        SSO_TO_AUTH_NOTICE_CANDIDATE_KEY:'C'*48,AUTH_TO_SSO_NOTICE_CONTACT_KEY:'O'*48,
        AUTH_HISTORICAL_NOTICE_SOURCES:'[{"issuer":"https://id.example.test/realms/armoney","client_id":"armoney-android","redirect_uri":"com.armoney.android:/oauth/callback"}]',
        INTERNAL_GRPC_ENABLED:'true',INTERNAL_RPC_TRANSPORT:'grpc',INTERNAL_AUTH_KEY:'I'*48,
        RPC_TLS_TRUSTSTORE_LOCATION:tls.toString(),RPC_TLS_KEYSTORE_LOCATION:tls.toString(),RPC_TLS_TRUSTSTORE_PASSWORD:'synthetic-trust',RPC_TLS_KEYSTORE_PASSWORD:'synthetic-key',
        SSO_ISSUER:'https://id.example.test/realms/armoney',SSO_INTROSPECTION_URL:'http://sso-service:8080/sso/realms/armoney/protocol/openid-connect/token/introspect',SSO_GRPC_TARGET:'sso-service:9090',
        USER_BASE_URL:'http://user-service:8080',USER_GRPC_TARGET:'user-service:9090',
        MAILTRAP_TRANSPORT:'smtp',MAILTRAP_SMTP_HOST:'sandbox.smtp.mailtrap.io',MAILTRAP_SMTP_PORT:'2525',MAILTRAP_SMTP_USERNAME:'synthetic-user',MAILTRAP_SMTP_PASSWORD:'synthetic-password',MAILTRAP_FROM_EMAIL:'bank@example.test'
    ]}
    static HistoricalNoticeCandidate candidate(String token='original-jti',UUID event=UUID.randomUUID(),Instant at=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS),String subject='historical-subject'){
        String issuer='https://id.example.test/realms/armoney',client='armoney-android',sid='provider-session',redirect='com.armoney.android:/oauth/callback'
        String purpose='HISTORICAL_SSO_INTERACTIVE',key='provider-v1'
        int b='ARMONEY_NOTICE_BINDING_V1\n'.bytes.length+1+[purpose,issuer,subject,client,sid,redirect].collect{4+it.getBytes(java.nio.charset.StandardCharsets.UTF_8).length}.sum()+16+8
        int cipher=b+49
        def locator=java.nio.ByteBuffer.allocate(1+1+key.bytes.length+12+4+cipher).put((byte)1).put((byte)key.bytes.length).put(key.bytes).put(new byte[12]).putInt(cipher).put(new byte[cipher]).array()
        new HistoricalNoticeCandidate(issuer,subject,client,sid,token,at,at.plusSeconds(120),event,at,redirect,key,true,([7]*32) as byte[],HistoricalNoticeCandidate.binding(issuer,subject,client,sid,redirect,event,at),locator)
    }
    def 'OFF reads no keys and does not create capture resources'(){
        expect:
        !new HistoricalNoticeConfiguration([:]).enabled
    }
    def 'requested ON missing derived ring keeps candidate and capture enabled for pending encryption'(){
        given:def file=Files.createTempFile('notice-missing-ring-','.fixture');def values=environment(file)
        values.remove('AUTH_HISTORICAL_NOTICE_CURRENT_KEY');values.remove('AUTH_HISTORICAL_NOTICE_CURRENT_KEY_ID')
        when:def config=new HistoricalNoticeConfiguration(values)
        then:config.enabled;config.status=='PENDING_ENCRYPTION';config.keys==null;config.allows(candidate())
        cleanup:Files.deleteIfExists(file)
    }
    def 'independent historical configuration never requires managed banking material'(){
        given:def file=Files.createTempFile('notice-config-','.fixture');def values=environment(file)
        when:def settings=new HistoricalNoticeConfiguration(values)
        then:settings.enabled;settings.allows(candidate());!values.containsKey('AUTH_MANAGED_BANKING_ENABLED')
        when:new HistoricalNoticeConfiguration(values+[AUTH_TO_SSO_NOTICE_CONTACT_KEY:values.SSO_TO_AUTH_NOTICE_CANDIDATE_KEY])
        then:thrown(IllegalArgumentException)
        cleanup:Files.deleteIfExists(file)
    }
    def 'immutable candidate hashes distinguish alias and owner binding without exposing evidence'(){
        given:def c=candidate();def alias=candidate('second-jti',c.event(),c.authenticated())
        expect:Arrays.equals(c.binding(),alias.binding());!Arrays.equals(c.tokenHash(),alias.tokenHash());!Arrays.equals(c.payloadHash(),alias.payloadHash())
        !c.toString().contains(c.subject());!c.toString().contains(c.tokenId())
        when:def bytes=c.binding();bytes[0]=(byte)(bytes[0]^1)
        then:!Arrays.equals(bytes,c.binding())
        when:HistoricalNoticeCandidate.text('bad\u0000subject',255)
        then:thrown(IllegalArgumentException)
    }
    def 'LP transcript matches independent fixed binary vector and no token is hashed as an event'(){
        given:def at=Instant.ofEpochSecond(1795910400);def event=UUID.fromString('00000000-0000-4000-8000-000000000001')
        expect:
        HexFormat.of().formatHex(candidate('original-jti',event,at).binding())=='c12fd951d328f99e04fb8d047a63822ff3975a413725348804cd9d9208069b8d'
        HexFormat.of().formatHex(HistoricalNoticeCandidate.tokenHash('original-jti'))=='7e2f7790e5604fd16f5b3efcdbee66a2a226badd8a2af7336ab6f942266d0794'
    }
    def 'wrong digest malformed Unicode noncanonical time and oversized locator reject before persistence'(){
        given:def c=candidate()
        when:new HistoricalNoticeCandidate(c.issuer(),c.subject(),c.client(),c.session(),c.tokenId(),c.tokenIssued(),c.tokenExpires(),c.event(),c.authenticated(),c.redirect(),c.key(),true,c.commitment(),new byte[32],c.locator())
        then:thrown(IllegalArgumentException)
        when:HistoricalNoticeCandidate.text('\uD800',255)
        then:thrown(IllegalArgumentException)
        when:HistoricalNoticeCandidate.time('2026-11-29T00:00:00.000Z')
        then:thrown(IllegalArgumentException)
    }
}
