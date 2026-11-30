package com.arman.bank.userservice.infrastructure

import spock.lang.Specification

class UserBridgeAdmissionSpec extends Specification {
    def 'shared purpose gate bounds combined adapter slots and migration window attempts'() {
        given:
        def gate=new UserBridgeAdmission(120)
        expect:
        (1..16).every { gate.acquire() }
        !gate.acquire()
        when:
        gate.release()
        then:
        gate.acquire()
        (1..120).every { gate.admit() }
        !gate.admit()
        !gate.admit()
    }
}
