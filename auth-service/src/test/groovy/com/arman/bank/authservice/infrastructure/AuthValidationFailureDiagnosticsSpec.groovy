package com.arman.bank.authservice.infrastructure

import com.arman.bank.authservice.application.AuthFailure
import com.arman.bank.authservice.domain.LoginProof
import spock.lang.Specification
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicLong
import java.util.function.LongSupplier
import java.util.function.Consumer

class AuthValidationFailureDiagnosticsSpec extends Specification {
    def 'default System Logger uses INFO fixed literal without Throwable'(){
        given:
        def logger=java.util.logging.Logger.getLogger(AuthValidationFailureDiagnostics.name)
        def records=[]
        def handler=new java.util.logging.Handler(){
            @Override void publish(java.util.logging.LogRecord record){records.add(record)}
            @Override void flush(){}
            @Override void close(){}
        }
        logger.addHandler(handler)
        when:
        System.getLogger(AuthValidationFailureDiagnostics.name).log(System.Logger.Level.INFO,'AUTH_VALIDATE_FAILURE OTHER_UNAVAILABLE')
        then:
        records.size()==1
        records[0].message=='AUTH_VALIDATE_FAILURE OTHER_UNAVAILABLE'
        records[0].level==java.util.logging.Level.INFO
        records[0].thrown==null
        cleanup:logger.removeHandler(handler)
    }
    def 'classification reads only direct typed codes and no exception prose or causes'(){
        given:
        def canary=new RuntimeException(){
            @Override String getMessage(){throw new AssertionError('message accessed')}
            @Override synchronized Throwable getCause(){throw new AssertionError('cause accessed')}
            @Override String toString(){throw new AssertionError('text accessed')}
        }
        expect:
        AuthValidationFailureDiagnostics.classify(new LoginProof.Failure(LoginProof.Error.RATE_LIMITED)).name()=='LOGIN_RATE_LIMITED'
        AuthValidationFailureDiagnostics.classify(new LoginProof.Failure(LoginProof.Error.UNAVAILABLE)).name()=='LOGIN_OTHER_UNAVAILABLE'
        AuthValidationFailureDiagnostics.classify(new LoginProof.Failure(LoginProof.Error.BAD_INPUT)).name()=='LOGIN_OTHER_UNAVAILABLE'
        AuthValidationFailureDiagnostics.classify(new AuthFailure(AuthFailure.Kind.UNAVAILABLE)).name()=='AUTH_UNAVAILABLE'
        AuthValidationFailureDiagnostics.classify(canary).name()=='OTHER_UNAVAILABLE'
    }
    def 'two fixed lines then quiet window suppression and backward clock never reopens'(){
        given:
        def now=new AtomicLong(100)
        def lines=[]
        def diagnostics=new AuthValidationFailureDiagnostics({now.get()} as LongSupplier,{lines.add(it)} as Consumer)
        when:
        diagnostics.report(AuthValidationFailureDiagnostics.Category.LOGIN_RATE_LIMITED)
        now.set(99)
        100.times{diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)}
        then:
        lines==['AUTH_VALIDATE_FAILURE LOGIN_RATE_LIMITED','AUTH_VALIDATE_FAILURE SUPPRESSED']
        when:
        now.set(1_000_000_099L);diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)
        then:lines.size()==2
        when:
        now.set(1_000_000_100L);diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)
        then:lines.last()=='AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE'
    }
    def 'suppression restarts quiet clock so boundary cannot burst more than two lines'(){
        given:
        def now=new AtomicLong(0);def lines=[]
        def diagnostics=new AuthValidationFailureDiagnostics({now.get()} as LongSupplier,{lines.add(it)} as Consumer)
        when:
        diagnostics.report(AuthValidationFailureDiagnostics.Category.OTHER_UNAVAILABLE)
        now.set(900_000_000L);diagnostics.report(AuthValidationFailureDiagnostics.Category.OTHER_UNAVAILABLE)
        now.set(1_000_000_001L);diagnostics.report(AuthValidationFailureDiagnostics.Category.OTHER_UNAVAILABLE)
        then:lines.size()==2
        when:
        now.set(1_900_000_000L);diagnostics.report(AuthValidationFailureDiagnostics.Category.OTHER_UNAVAILABLE)
        then:lines.size()==3
    }
    def 'concurrent failures cannot create unbounded diagnostics'(){
        given:
        def lines=new CopyOnWriteArrayList<String>()
        def diagnostics=new AuthValidationFailureDiagnostics({0L} as LongSupplier,{lines.add(it)} as Consumer)
        def workers=Executors.newFixedThreadPool(8)
        when:
        def futures=(1..100).collect{workers.submit({diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)} as Runnable)}
        futures.each{it.get(3,TimeUnit.SECONDS)}
        then:
        lines.size()==2
        lines.toSet()==['AUTH_VALIDATE_FAILURE AUTH_UNAVAILABLE','AUTH_VALIDATE_FAILURE SUPPRESSED'] as Set
        cleanup:workers.shutdownNow();workers.awaitTermination(3,TimeUnit.SECONDS)
    }
    def 'logger executes outside state lock and logger failure never escapes'(){
        given:
        def entered=new CountDownLatch(1);def release=new CountDownLatch(1)
        def lines=new CopyOnWriteArrayList<String>()
        def diagnostics=new AuthValidationFailureDiagnostics({0L} as LongSupplier,{String line->
            if(line.endsWith('AUTH_UNAVAILABLE')){entered.countDown();if(!release.await(3,TimeUnit.SECONDS))throw new IllegalStateException('fixture release missing')}
            lines.add(line)
        } as Consumer)
        def workers=Executors.newFixedThreadPool(2)
        when:
        def first=workers.submit({diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)} as Runnable)
        assert entered.await(2,TimeUnit.SECONDS)
        def second=workers.submit({diagnostics.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)} as Runnable)
        second.get(1,TimeUnit.SECONDS)
        then:lines==['AUTH_VALIDATE_FAILURE SUPPRESSED']
        when:release.countDown();first.get(2,TimeUnit.SECONDS)
        then:lines.size()==2
        when:
        def failing=new AuthValidationFailureDiagnostics({0L} as LongSupplier,{throw new IllegalStateException('PRIVATE_CANARY')} as Consumer)
        failing.report(AuthValidationFailureDiagnostics.Category.AUTH_UNAVAILABLE)
        then:noExceptionThrown()
        cleanup:release.countDown();workers.shutdownNow();workers.awaitTermination(3,TimeUnit.SECONDS)
    }
}
