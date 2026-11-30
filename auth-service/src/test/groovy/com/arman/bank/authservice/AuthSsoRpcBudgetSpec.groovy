package com.arman.bank.authservice.infrastructure
import com.arman.bank.authservice.domain.LoginProof
import io.grpc.Context
import spock.lang.Specification
import java.util.concurrent.*
class AuthSsoRpcBudgetSpec extends Specification {
    def timer=Executors.newSingleThreadScheduledExecutor()
    def cleanup(){timer.shutdownNow()}
    def 'nested budget carries remaining deadline and restores earlier scope after exception'(){
        given:
        def context=Context.current().withDeadlineAfter(200,TimeUnit.MILLISECONDS,timer)
        long outer=0,nested=0
        when:
        context.run{
            try(def scope=AuthSsoRpcBudget.begin()){
                outer=AuthSsoRpcBudget.originalStartedOrNow()
                assert System.nanoTime()-outer>=TimeUnit.SECONDS.toNanos(3)
                try{try(def inner=AuthSsoRpcBudget.begin()){nested=AuthSsoRpcBudget.originalStartedOrNow();throw new IllegalStateException('synthetic')}}
                catch(IllegalStateException expected){}
                assert AuthSsoRpcBudget.originalStartedOrNow()==outer
            }
        }
        then:
        nested<=outer&&outer-nested<TimeUnit.MILLISECONDS.toNanos(20)
        Math.abs(System.nanoTime()-AuthSsoRpcBudget.originalStartedOrNow())<TimeUnit.MILLISECONDS.toNanos(20)
        cleanup:
        context.cancel(null)
    }
    def 'cancellation and exhausted original budget deny and clean thread reuse'(){
        given:
        def executor=Executors.newSingleThreadExecutor()
        when:
        def denied=executor.submit({
            def context=Context.current().withCancellation()
            boolean rejected=false
            context.run{
                try(def scope=AuthSsoRpcBudget.begin()){
                    context.cancel(null)
                    try{AuthSsoRpcBudget.check()}catch(LoginProof.Failure failure){rejected=failure.error()==LoginProof.Error.UNAVAILABLE}
                }
            }
            rejected
        } as Callable<Boolean>).get(3,TimeUnit.SECONDS)
        def reused=executor.submit({AuthSsoRpcBudget.check();Math.abs(System.nanoTime()-AuthSsoRpcBudget.originalStartedOrNow())<TimeUnit.MILLISECONDS.toNanos(20)} as Callable<Boolean>).get(3,TimeUnit.SECONDS)
        then:
        denied&&reused
        when:
        def expired=Context.current().withDeadlineAfter(-1,TimeUnit.NANOSECONDS,timer)
        expired.run{AuthSsoRpcBudget.begin()}
        then:
        thrown(LoginProof.Failure)
        cleanup:
        executor.shutdownNow();expired?.cancel(null)
    }
    def 'HTTP empty scope remains independent of unrelated cancelled context'(){
        given:
        def context=Context.current().withCancellation();context.cancel(null)
        expect:
        context.call{AuthSsoRpcBudget.check();true}
    }
}
