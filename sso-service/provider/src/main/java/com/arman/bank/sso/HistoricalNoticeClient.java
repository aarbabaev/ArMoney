package com.arman.bank.sso;

import com.arman.bank.rpc.auth.v1.*;
import com.arman.bank.runtime.rpc.RpcCalls;
import io.grpc.Channel;
import java.util.Set;
import java.util.concurrent.*;

final class HistoricalNoticeClient implements AutoCloseable {
    private final AuthHistoricalNoticeRpcGrpc.AuthHistoricalNoticeRpcFutureStub stub;
    private final Semaphore capacity=new Semaphore(16);
    private final Set<Future<?>> pending=ConcurrentHashMap.newKeySet();
    private volatile boolean closed;
    HistoricalNoticeClient(Channel channel){stub=AuthHistoricalNoticeRpcGrpc.newFutureStub(channel);}
    void register(HistoricalNoticeCrypto.Snapshot snapshot,String jti,long issued,long expires,InvocationDeadline deadline){
        if(closed||!capacity.tryAcquire())throw HistoricalNoticeCrypto.invalid();
        Future<RegisterHistoricalNoticeCandidateResponse> future=null;InvocationDeadline.Registration registration=null;boolean complete=false;
        try{var request=HistoricalNoticeCandidate.request(snapshot,jti,issued,expires);deadline.requireOpen();if(closed)throw HistoricalNoticeCrypto.invalid();future=RpcCalls.boundedPurpose(stub,deadline.remaining()).registerCandidate(request);pending.add(future);if(closed)future.cancel(true);registration=deadline.registerExchange(future);var reply=future.get(deadline.remaining().toNanos(),TimeUnit.NANOSECONDS);deadline.requireOpen();if(closed)throw HistoricalNoticeCrypto.invalid();HistoricalNoticeCandidate.acknowledge(reply,snapshot,jti,issued,expires);complete=true;}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw HistoricalNoticeCrypto.invalid();}
        catch(Exception e){throw HistoricalNoticeCrypto.invalid();}
        finally{if(!complete){deadline.cancelOwnedExchange();if(future!=null)future.cancel(true);}if(registration!=null)registration.close();if(future!=null)pending.remove(future);capacity.release();}
    }
    @Override public void close(){closed=true;pending.forEach(f->f.cancel(true));}
}
