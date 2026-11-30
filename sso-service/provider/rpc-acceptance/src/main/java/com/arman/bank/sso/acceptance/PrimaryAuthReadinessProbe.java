package com.arman.bank.sso.acceptance;

import java.net.HttpURLConnection;
import java.net.URI;
import java.util.concurrent.TimeUnit;

/** Fixed, read-only restoration probe; never reads or prints response bodies. */
public final class PrimaryAuthReadinessProbe {
    private static final URI TARGET=URI.create("http://auth-backend:8080/health/ready");
    private PrimaryAuthReadinessProbe() {}
    static boolean readyStatus(int status){return status==200;}
    public static void main(String[] args)throws Exception{
        if(args.length!=1)throw new IllegalArgumentException("Readiness probe rejected");
        long millis=Long.parseLong(args[0]);
        if(millis<1||millis>120000)throw new IllegalArgumentException("Readiness probe rejected");
        long end=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(millis);
        while(System.nanoTime()<end){
            var connection=(HttpURLConnection)TARGET.toURL().openConnection(java.net.Proxy.NO_PROXY);
            try{
                int remaining=(int)Math.max(1,Math.min(2000,TimeUnit.NANOSECONDS.toMillis(end-System.nanoTime())));
                connection.setConnectTimeout(remaining);connection.setReadTimeout(remaining);
                connection.setInstanceFollowRedirects(false);connection.setRequestMethod("GET");
                if(readyStatus(connection.getResponseCode()))return;
            }catch(java.io.IOException unavailable){/* No raw transport details leave this probe. */}
            finally{connection.disconnect();}
            long remaining=end-System.nanoTime();
            if(remaining>0)TimeUnit.NANOSECONDS.sleep(Math.min(remaining,TimeUnit.SECONDS.toNanos(1)));
        }
        throw new IllegalStateException("Primary readiness unavailable");
    }
}
