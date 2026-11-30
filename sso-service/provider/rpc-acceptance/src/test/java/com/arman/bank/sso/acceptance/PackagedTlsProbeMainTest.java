package com.arman.bank.sso.acceptance;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class PackagedTlsProbeMainTest {
    @Test void boundedDirectionUsesOnlyExactTransportFrameNamesAndRemainsFailure(){
        var error=new java.net.SocketException("PRIVATE_CANARY"){
            @Override public String getMessage(){throw new AssertionError();}
            @Override public synchronized Throwable getCause(){throw new AssertionError();}
        };
        var read=new StackTraceElement("sun.security.ssl.SSLSocketInputRecord","read","PRIVATE_PATH",123);
        var write=new StackTraceElement("sun.security.ssl.SSLSocketOutputRecord","flush","PRIVATE_PATH",456);
        for(var direction:PackagedTlsProbeMain.IoDirection.values()){
            error.setStackTrace(direction==PackagedTlsProbeMain.IoDirection.READ?new StackTraceElement[]{read}:direction==PackagedTlsProbeMain.IoDirection.WRITE?new StackTraceElement[]{write}:new StackTraceElement[]{read,write});
            var failure=new PackagedTlsProbeMain.ProbeFailure(PackagedTlsProbeMain.Stage.HANDSHAKE,error);
            assertEquals(direction,failure.direction);assertEquals(PackagedTlsProbeMain.FailureClass.SOCKET_EXCEPTION,failure.kind);
            String receipt=PackagedTlsProbeMain.failureReceipt(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT,failure);
            assertTrue(receipt.contains("not_verified"));assertTrue(receipt.contains(direction.name()));assertFalse(receipt.contains("PRIVATE"));
        }
        for(var frames:List.of(new StackTraceElement[0],new StackTraceElement[]{new StackTraceElement("foreign.SSLSocketInputRecord","read","PRIVATE",1)},new StackTraceElement[]{new StackTraceElement("sun.security.ssl.SSLSocketInputRecord","decode","PRIVATE",1)})){
            error.setStackTrace(frames);assertEquals(PackagedTlsProbeMain.IoDirection.UNKNOWN,PackagedTlsProbeMain.ioDirection(error));
        }
        var longTrace=new StackTraceElement[33];Arrays.fill(longTrace,read);error.setStackTrace(longTrace);
        assertEquals(PackagedTlsProbeMain.IoDirection.UNKNOWN,PackagedTlsProbeMain.ioDirection(error));
        assertNull(new PackagedTlsProbeMain.ProbeFailure(PackagedTlsProbeMain.Stage.CONNECT,error).direction);
        assertNull(new PackagedTlsProbeMain.ProbeFailure(PackagedTlsProbeMain.Stage.HANDSHAKE,new java.io.EOFException()).direction);
    }
    Properties properties() {
        var p = new Properties(); p.setProperty("mode", "TRUSTED");
        p.setProperty("trust_password", "a".repeat(64)); p.setProperty("key_password", "b".repeat(64)); return p;
    }
    @Test void failureReceiptsExposeOnlyClosedStageAndClassWithoutUnderlyingThrowable(){
        for(var stage:PackagedTlsProbeMain.Stage.values()){
            var safe=new PackagedTlsProbeMain.ProbeFailure(stage,new javax.net.ssl.SSLHandshakeException("PRIVATE_CANARY"));
            assertNull(safe.getCause());assertEquals(0,safe.getSuppressed().length);assertEquals(0,safe.getStackTrace().length);
            String receipt=PackagedTlsProbeMain.failureReceipt(PackagedTlsProbeMain.Mode.TRUSTED,safe.stage,safe.kind);
            assertTrue(receipt.contains("\"stage\":\""+stage.name()+"\""));assertTrue(receipt.contains("SSL_HANDSHAKE"));assertFalse(receipt.contains("PRIVATE"));
        }
        assertEquals(PackagedTlsProbeMain.FailureClass.FILE_MISSING,PackagedTlsProbeMain.failureClass(new java.nio.file.NoSuchFileException("PRIVATE_CANARY")));
        assertEquals(PackagedTlsProbeMain.FailureClass.TIMEOUT,PackagedTlsProbeMain.failureClass(new java.net.SocketTimeoutException("PRIVATE_CANARY")));
        assertEquals(PackagedTlsProbeMain.FailureClass.OTHER,PackagedTlsProbeMain.failureClass(new Exception("PRIVATE_CANARY")));
        String load=PackagedTlsProbeMain.failureReceipt(null,PackagedTlsProbeMain.Stage.LOAD,PackagedTlsProbeMain.FailureClass.ILLEGAL_ARGUMENT);
        assertTrue(load.contains("\"mode\":\"UNKNOWN\""));assertTrue(load.contains("not_verified"));
    }
    @Test void eofAndSocketRemainFailuresWithoutReadingMessagesOrCauses(){
        var eof=new java.io.EOFException(){
            @Override public String getMessage(){throw new AssertionError();}
            @Override public synchronized Throwable getCause(){throw new AssertionError();}
        };
        var socket=new java.net.SocketException(){
            @Override public String getMessage(){throw new AssertionError();}
            @Override public synchronized Throwable getCause(){throw new AssertionError();}
        };
        for(var error:List.of(eof,socket)){
            var expected=error==eof?PackagedTlsProbeMain.FailureClass.EOF_EXCEPTION:PackagedTlsProbeMain.FailureClass.SOCKET_EXCEPTION;
            assertEquals(expected,PackagedTlsProbeMain.failureClass(error));
            var failure=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT),new ScriptedIo(error,null,null)));
            assertEquals(expected,failure.kind);assertEquals(PackagedTlsProbeMain.Stage.HANDSHAKE,failure.stage);
            assertTrue(PackagedTlsProbeMain.failureReceipt(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT,failure.stage,failure.kind).contains("not_verified"));
        }
        assertEquals(PackagedTlsProbeMain.FailureClass.CONNECT,PackagedTlsProbeMain.failureClass(new java.net.ConnectException()));
        assertEquals(PackagedTlsProbeMain.FailureClass.TIMEOUT,PackagedTlsProbeMain.failureClass(new java.net.SocketTimeoutException()));
    }
    @Test void actualHandshakeRejectionRemainsPrimaryWhenBothResourceClosesThrowIo()throws Exception{
        for(var mode:List.of(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT,PackagedTlsProbeMain.Mode.UNTRUSTED_CLIENT_CERT,PackagedTlsProbeMain.Mode.WRONG_HOSTNAME)){
            var handshake=new javax.net.ssl.SSLHandshakeException("PRIVATE_HANDSHAKE");
            var io=new ScriptedIo(handshake,new java.io.IOException("PRIVATE_TLS_CLOSE"),new java.io.IOException("PRIVATE_CONNECTED_CLOSE"));
            assertEquals("rejected",PackagedTlsProbeMain.probe(settings(mode),io));
            assertEquals(1,io.tls.closes);assertEquals(1,io.connected.closes);assertEquals(2,handshake.getSuppressed().length);
        }
    }
    @Test void arbitraryHandshakeIoAndSuccessfulHandshakeCloseErrorsNeverCountAsRejection()throws Exception{
        for(var error:List.of(new java.io.IOException("PRIVATE"),new java.io.EOFException("PRIVATE"),new java.net.SocketException("PRIVATE"),new java.net.SocketTimeoutException("PRIVATE"))){
            var failure=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT),new ScriptedIo(error,null,null)));
            assertEquals(PackagedTlsProbeMain.Stage.HANDSHAKE,failure.stage);
        }
        for(var mode:PackagedTlsProbeMain.Mode.values()){
            var failure=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(mode),new ScriptedIo(null,new javax.net.ssl.SSLHandshakeException("PRIVATE_CLOSE_ONLY"),null)));
            assertEquals(PackagedTlsProbeMain.Stage.ASSERTION,failure.stage);
        }
        var trusted=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(PackagedTlsProbeMain.Mode.TRUSTED),new ScriptedIo(new javax.net.ssl.SSLHandshakeException("PRIVATE"),new java.io.IOException("PRIVATE"),null)));
        assertEquals(PackagedTlsProbeMain.Stage.HANDSHAKE,trusted.stage);assertEquals(PackagedTlsProbeMain.FailureClass.SSL_HANDSHAKE,trusted.kind);
        for(var mode:PackagedTlsProbeMain.Mode.values())if(mode!=PackagedTlsProbeMain.Mode.TRUSTED)
            assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(mode),new ScriptedIo(null,null,null)));
        assertEquals("accepted",PackagedTlsProbeMain.probe(settings(PackagedTlsProbeMain.Mode.TRUSTED),new ScriptedIo(null,null,null)));
        var positiveClose=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(settings(PackagedTlsProbeMain.Mode.TRUSTED),new ScriptedIo(null,new java.io.IOException("PRIVATE"),null)));
        assertEquals(PackagedTlsProbeMain.Stage.ASSERTION,positiveClose.stage);
    }
    @Test void contextOrConnectHandshakeExceptionsCannotMasqueradeAsServerRejection(){
        var mode=settings(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT);
        var contextFailure=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(mode,new PackagedTlsProbeMain.ProbeIo(){
            @Override javax.net.ssl.SSLContext context(PackagedTlsProbeMain.Settings ignored)throws Exception{throw new javax.net.ssl.SSLHandshakeException("PRIVATE_CONTEXT");}
        }));
        assertEquals(PackagedTlsProbeMain.Stage.CONTEXT,contextFailure.stage);
        var connected=new CloseSocket(new java.io.IOException("PRIVATE_CLOSE"));
        var connectFailure=assertThrows(PackagedTlsProbeMain.ProbeFailure.class,()->PackagedTlsProbeMain.probe(mode,new PackagedTlsProbeMain.ProbeIo(){
            @Override javax.net.ssl.SSLContext context(PackagedTlsProbeMain.Settings ignored){return null;}
            @Override java.net.Socket open(){return connected;}
            @Override void connect(java.net.Socket ignored)throws Exception{throw new javax.net.ssl.SSLHandshakeException("PRIVATE_CONNECT");}
        }));
        assertEquals(PackagedTlsProbeMain.Stage.CONNECT,connectFailure.stage);assertEquals(1,connected.closes);
    }
    PackagedTlsProbeMain.Settings settings(PackagedTlsProbeMain.Mode mode){return new PackagedTlsProbeMain.Settings(mode,"a".repeat(64),"b".repeat(64));}
    static final class ScriptedIo extends PackagedTlsProbeMain.ProbeIo{
        final CloseSocket connected;final HandshakeSocket tls;
        ScriptedIo(java.io.IOException handshake,java.io.IOException tlsClose,java.io.IOException connectedClose){connected=new CloseSocket(connectedClose);tls=new HandshakeSocket(handshake,tlsClose);}
        @Override javax.net.ssl.SSLContext context(PackagedTlsProbeMain.Settings settings){return null;}
        @Override java.net.Socket open(){return connected;}
        @Override void connect(java.net.Socket socket){assertSame(connected,socket);}
        @Override javax.net.ssl.SSLSocket wrap(javax.net.ssl.SSLContext context,java.net.Socket socket,String host){assertSame(connected,socket);assertTrue(Set.of("sso-service","fixture.invalid").contains(host));return tls;}
    }
    static final class CloseSocket extends java.net.Socket{
        final java.io.IOException failure;int closes;CloseSocket(java.io.IOException failure){this.failure=failure;}
        @Override public void close()throws java.io.IOException{closes++;if(failure!=null)throw failure;}
    }
    static final class HandshakeSocket extends javax.net.ssl.SSLSocket{
        final java.io.IOException handshake,close;int closes;
        HandshakeSocket(java.io.IOException handshake,java.io.IOException close){this.handshake=handshake;this.close=close;}
        @Override public void startHandshake()throws java.io.IOException{if(handshake!=null)throw handshake;}
        @Override public void close()throws java.io.IOException{closes++;if(close!=null)throw close;}
        @Override public void setSoTimeout(int timeout){assertEquals(4000,timeout);}
        @Override public void setSSLParameters(javax.net.ssl.SSLParameters parameters){assertEquals("HTTPS",parameters.getEndpointIdentificationAlgorithm());assertArrayEquals(new String[]{"TLSv1.2"},parameters.getProtocols());}
        @Override public String getApplicationProtocol(){return "h2";}
        @Override public String[] getSupportedCipherSuites(){return new String[0];}
        @Override public String[] getEnabledCipherSuites(){return new String[0];}
        @Override public void setEnabledCipherSuites(String[] suites){}
        @Override public String[] getSupportedProtocols(){return new String[0];}
        @Override public String[] getEnabledProtocols(){return new String[0];}
        @Override public void setEnabledProtocols(String[] protocols){}
        @Override public javax.net.ssl.SSLSession getSession(){return null;}
        @Override public void addHandshakeCompletedListener(javax.net.ssl.HandshakeCompletedListener listener){}
        @Override public void removeHandshakeCompletedListener(javax.net.ssl.HandshakeCompletedListener listener){}
        @Override public void setUseClientMode(boolean mode){}
        @Override public boolean getUseClientMode(){return true;}
        @Override public void setNeedClientAuth(boolean need){}
        @Override public boolean getNeedClientAuth(){return false;}
        @Override public void setWantClientAuth(boolean want){}
        @Override public boolean getWantClientAuth(){return false;}
        @Override public void setEnableSessionCreation(boolean enabled){}
        @Override public boolean getEnableSessionCreation(){return true;}
    }
    @Test void closedModesAndNoCredentialDiagnostics() {
        for (var mode : PackagedTlsProbeMain.Mode.values()) {
            var p = properties(); p.setProperty("mode", mode.name());
            var settings = PackagedTlsProbeMain.parse(p);
            assertEquals(mode, settings.mode()); assertEquals("PackagedTlsSettings[REDACTED]", settings.toString());
        }
    }
    @Test void unknownTargetsAndModesAreRejected() {
        var p = properties(); p.setProperty("target", "elsewhere:9090");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
        p.remove("target"); p.setProperty("mode", "SKIP_TLS");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
    }
    @Test void privateCredentialsHaveClosedFormat() {
        var p = properties(); p.setProperty("trust_password", "short");
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.parse(p));
    }
    @Test void endpointVerificationAndH2RemainEnabledForAllModes() {
        for (var mode : PackagedTlsProbeMain.Mode.values()) {
            var p = PackagedTlsProbeMain.parameters(mode);
            assertEquals("HTTPS", p.getEndpointIdentificationAlgorithm());
            assertArrayEquals(new String[]{"h2"}, p.getApplicationProtocols());
            assertArrayEquals(new String[]{"TLSv1.2"}, p.getProtocols());
            assertEquals(1, p.getServerNames().size());
        }
    }
    @Test void receiptsCannotTurnUnexpectedAcceptanceIntoSuccess() {
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.receipt(PackagedTlsProbeMain.Mode.MISSING_CLIENT_CERT, "accepted"));
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.receipt(PackagedTlsProbeMain.Mode.TRUSTED, "rejected"));
    }
    @Test void commandLineSecretsAndOtherPathsAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.load(new String[]{"/tmp/probe.properties"}, Map.of()));
        assertThrows(IllegalArgumentException.class, () -> PackagedTlsProbeMain.load(new String[]{"/run/armoney-rpc/packaged-tls.properties", "password"}, Map.of()));
    }
}
