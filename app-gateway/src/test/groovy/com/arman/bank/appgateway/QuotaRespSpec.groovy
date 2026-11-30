package com.arman.bank.appgateway

import spock.lang.Specification

class QuotaRespSpec extends Specification {
    def 'fragmented frames preserve integer precision nullable bulk values and bounded arrays'() {
        given:
        byte[] bytes = '*3\r\n:1\r\n:1790000000000000\r\n:29833333\r\n'.getBytes('US-ASCII')
        def fragmented = new FilterInputStream(new ByteArrayInputStream(bytes)) {
            @Override int read(byte[] b, int off, int len) { super.read(b, off, Math.min(len,1)) }
        }
        expect:
        QuotaResp.read(fragmented) == [1L,1790000000000000L,29833333L]
        QuotaResp.read(new ByteArrayInputStream('*2\r\n$-1\r\n$0\r\n\r\n'.getBytes('US-ASCII'))) == [null,'']
    }
    def 'malformed error noncanonical or oversized RESP fails without retaining server diagnostic: #label'() {
        when: QuotaResp.read(new ByteArrayInputStream(frame.getBytes('US-ASCII')))
        then:
        def error = thrown(IOException)
        error.message == 'Invalid quota protocol response'
        where:
        label                 | frame
        'error'               | '-OOM sensitive synthetic argument\r\n'
        'unknown'             | '>1\r\n'
        'leading zero'        | ':01\r\n'
        'minus zero'          | ':-0\r\n'
        'plus sign'           | ':+1\r\n'
        'integer overflow'    | ':9223372036854775808\r\n'
        'noninteger'          | ':1.0\r\n'
        'overlong bulk'       | '$513\r\n'
        'oversized array'     | '*17\r\n'
        'negative array'      | '*-1\r\n'
        'too deep'            | '*1\r\n*1\r\n*1\r\n:1\r\n'
        'bare LF'             | '+OK\n'
        'invalid terminator'  | '$1\r\na\rX'
        'truncated bulk'      | '$2\r\na'
    }
    def 'writer emits only RESP bulk arguments and never inline credential commands'() {
        given: def out = new ByteArrayOutputStream()
        when: QuotaResp.write(out, 'AUTH', 'synthetic-user', 'synthetic-password-with-32-characters')
        then:
        QuotaResp.read(new ByteArrayInputStream(out.toByteArray())) == ['AUTH','synthetic-user','synthetic-password-with-32-characters']
        when: QuotaResp.decimal('01', 60)
        then: thrown(IOException)
    }
}
