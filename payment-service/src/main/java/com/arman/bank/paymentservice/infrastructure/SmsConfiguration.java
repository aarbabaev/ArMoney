package com.arman.bank.paymentservice.infrastructure;
import java.net.URI;
import java.util.*;
/** Only the development sandbox is configurable; no external provider mode exists. */
public final class SmsConfiguration {
    public final boolean enabled;
    final URI authOrigin,smsOrigin;
    final String contactKey,sendToken;
    public SmsConfiguration(Map<String,String> env) {
        String flag=env.getOrDefault("TRANSACTION_SMS_ENABLED","false");
        if(!Set.of("true","false").contains(flag)) throw new IllegalArgumentException("Invalid transaction SMS flag");
        enabled=flag.equals("true");
        if(!enabled) { authOrigin=smsOrigin=null;contactKey=sendToken=null;return; }
        smsOrigin=sandboxOrigin(env.getOrDefault("TRANSACTION_SMS_BASE_URL","http://sms-sandbox:8080"));
        authOrigin=origin(required(env,"AUTH_BASE_URL"));
        contactKey=required(env,"INTERNAL_AUTH_KEY");
        sendToken=required(env,"TRANSACTION_SMS_SEND_TOKEN");
        if(contactKey.length()<32 || contactKey.length()>256 || !sendToken.matches("[A-Za-z0-9_-]{32,128}"))
            throw new IllegalArgumentException("Invalid transaction SMS credential");
        if(contactKey.equals(sendToken)) throw new IllegalArgumentException("SMS credentials must be distinct");
        for(String name:List.of("SMS_SANDBOX_READ_TOKEN")) {
            if(sendToken.equals(env.get(name)) || contactKey.equals(env.get(name))) throw new IllegalArgumentException("Transaction SMS requires dedicated credentials");
        }
    }
    private static String required(Map<String,String> e,String n) { var v=e.get(n);if(v==null || v.isBlank()) throw new IllegalArgumentException("Missing "+n);return v; }
    static URI origin(String value) {
        try {
            var u=URI.create(value);
            if(!Set.of("http","https").contains(u.getScheme()) || u.getHost()==null || u.getUserInfo()!=null
                || u.getQuery()!=null || u.getFragment()!=null || !(u.getPath().isEmpty() || u.getPath().equals("/"))) throw new IllegalArgumentException();
            return u;
        } catch(RuntimeException invalid) { throw new IllegalArgumentException("Invalid SMS dependency origin"); }
    }
    static URI sandboxOrigin(String value) {
        var u=origin(value);
        if(!"http".equals(u.getScheme()) || !"sms-sandbox".equals(u.getHost()) || u.getPort()!=8080)
            throw new IllegalArgumentException("Transaction SMS requires the private local sandbox");
        return u;
    }
}
