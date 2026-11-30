package com.arman.bank.authservice.infrastructure;

import com.arman.bank.authservice.domain.LoginProof;
import io.grpc.Context;
import java.util.concurrent.TimeUnit;

/** Lexical technical budget for one purpose RPC. No domain dependency on transport context. */
final class AuthSsoRpcBudget implements AutoCloseable {
    private static final long LIMIT=TimeUnit.SECONDS.toNanos(4);
    private static final ThreadLocal<Long> START=new ThreadLocal<>();
    private final Long previous;
    private final Thread owner=Thread.currentThread();
    private boolean closed;
    private AuthSsoRpcBudget(){
        previous=START.get();long now=System.nanoTime();long remaining=LIMIT;
        var deadline=Context.current().getDeadline();
        if(deadline!=null)remaining=Math.min(remaining,deadline.timeRemaining(TimeUnit.NANOSECONDS));
        if(previous!=null)remaining=Math.min(remaining,LIMIT-(now-previous));
        if(Context.current().isCancelled()||remaining<=0)throw unavailable();
        START.set(now-(LIMIT-remaining));
    }
    static AuthSsoRpcBudget begin(){return new AuthSsoRpcBudget();}
    static long originalStartedOrNow(){Long value=START.get();return value==null?System.nanoTime():value;}
    static void check(){
        Long start=START.get();
        if(start!=null){long elapsed=System.nanoTime()-start;if(elapsed<0||elapsed>=LIMIT||Context.current().isCancelled()||Thread.currentThread().isInterrupted())throw unavailable();}
    }
    @Override public void close(){
        if(Thread.currentThread()!=owner)throw new IllegalStateException("RPC budget ownership rejected");
        if(closed)return;closed=true;
        if(previous==null)START.remove();else START.set(previous);
    }
    private static LoginProof.Failure unavailable(){return new LoginProof.Failure(LoginProof.Error.UNAVAILABLE);}
}
