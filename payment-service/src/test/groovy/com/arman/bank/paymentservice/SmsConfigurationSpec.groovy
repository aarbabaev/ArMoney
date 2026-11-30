package com.arman.bank.paymentservice
import com.arman.bank.paymentservice.infrastructure.SmsConfiguration
import spock.lang.*
class SmsConfigurationSpec extends Specification {
    def env() {[TRANSACTION_SMS_ENABLED:'true',AUTH_BASE_URL:'http://auth-service:8080',INTERNAL_AUTH_KEY:'a'*32,TRANSACTION_SMS_SEND_TOKEN:'s'*32]}
    def 'disabled by default and private sandbox accepts existing sender credential'() {
        expect:
        !new SmsConfiguration([:]).enabled
        new SmsConfiguration(env()+[VERIFICATION_SMS_SEND_TOKEN:'s'*32]).enabled
    }
    @Unroll
    def 'rejects unsafe configuration #change'() {
        when:
        new SmsConfiguration(env()+change)
        then:
        thrown(IllegalArgumentException)
        where:
        change << [[TRANSACTION_SMS_ENABLED:'yes'],[TRANSACTION_SMS_BASE_URL:'https://provider.example'],
                   [TRANSACTION_SMS_BASE_URL:'http://sms-sandbox:8080/redirect'],[TRANSACTION_SMS_SEND_TOKEN:'short'],
                   [SMS_SANDBOX_READ_TOKEN:'s'*32],[INTERNAL_AUTH_KEY:'s'*32]]
    }
}
