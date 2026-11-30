package com.arman.bank.userservice.infrastructure;

import io.grpc.Context;
import io.grpc.Status;
import java.util.concurrent.TimeUnit;

final class UserAuthRpcBudget {
    private UserAuthRpcBudget() {}
    static long originalStarted() {
        long now=System.nanoTime();var deadline=Context.current().getDeadline();
        return deadline==null?now:now-(4_000_000_000L-Math.max(0L,Math.min(4_000_000_000L,deadline.timeRemaining(TimeUnit.NANOSECONDS))));
    }
    static long remaining(long originalStarted,long cap) {
        long elapsed=System.nanoTime()-originalStarted;
        if(elapsed<0||elapsed>=4_000_000_000L||Context.current().isCancelled())throw Status.DEADLINE_EXCEEDED.asRuntimeException();
        long remaining=Math.min(cap,4_000_000_000L-elapsed);var deadline=Context.current().getDeadline();
        if(deadline!=null)remaining=Math.min(remaining,deadline.timeRemaining(TimeUnit.NANOSECONDS));
        if(remaining<=0)throw Status.DEADLINE_EXCEEDED.asRuntimeException();return remaining;
    }
}
