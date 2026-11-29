package com.arman.bank.sso;

import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import static org.junit.jupiter.api.Assertions.*;

final class SsoRpcStartupDiagnosticTest {
    @Test void everyMarkerContainsOnlyTheTwoClosedEnums(){
        for(var stage:SsoRpcResources.StartupStage.values())for(var kind:SsoRpcResources.StartupFailureClass.values()){
            var safe=new SsoRpcResources.StartupException(stage,kind);
            assertEquals("ARMONEY_SSO_RPC_STARTUP stage="+stage.name()+" class="+kind.name(),safe.getMessage());
            assertNull(safe.getCause());assertEquals(0,safe.getSuppressed().length);assertEquals(0,safe.getStackTrace().length);
            assertEquals(stage,safe.stage());assertEquals(kind,safe.failureClass());
        }
    }
    @Test void underlyingSecretsCausesSuppressedValuesAndStacksCannotBeRetained(){
        var original=new IOException("PRIVATE_SENTINEL https://private.invalid",new IllegalArgumentException("PRIVATE_CAUSE"));
        original.addSuppressed(new IllegalStateException("PRIVATE_SUPPRESSED"));
        var safe=SsoRpcResources.startupFailure(SsoRpcResources.StartupStage.OUTBOUND_CHANNEL_OPEN,original);
        assertEquals(SsoRpcResources.StartupFailureClass.IO,safe.failureClass());
        safe.addSuppressed(original);
        assertEquals(0,safe.getSuppressed().length);
        assertThrows(IllegalStateException.class,()->safe.initCause(original));
        var text=new StringWriter();safe.printStackTrace(new PrintWriter(text));
        assertFalse(text.toString().contains("PRIVATE_"));assertFalse(text.toString().contains("private.invalid"));
        assertFalse(text.toString().contains("Caused by"));assertNull(safe.getCause());
    }
    @Test void unknownExceptionIsNeverAskedToExposeItsMessageCauseOrText(){
        var original=new RuntimeException("PRIVATE_SENTINEL"){
            @Override public String getMessage(){throw new AssertionError("Do not read private message");}
            @Override public synchronized Throwable getCause(){throw new AssertionError("Do not read private cause");}
            @Override public String toString(){throw new AssertionError("Do not format private exception");}
        };
        var safe=SsoRpcResources.startupFailure(SsoRpcResources.StartupStage.MODEL_PREPARE,original);
        assertEquals(SsoRpcResources.StartupFailureClass.UNKNOWN,safe.failureClass());assertNull(safe.getCause());
    }
    @Test void factoryPreservesOnlyTheAlreadySafeStageException(){
        var safe=new SsoRpcResources.StartupException(SsoRpcResources.StartupStage.SERVER_OPEN,SsoRpcResources.StartupFailureClass.IO);
        assertSame(safe,StatusResourceFactory.startupUnavailable(safe));
        var generic=StatusResourceFactory.startupUnavailable(new Exception("PRIVATE_SENTINEL"));
        assertEquals("SSO private observation startup unavailable",generic.getMessage());
        assertNull(generic.getCause());assertEquals(0,generic.getSuppressed().length);
    }
    @Test void knownTypeClassificationDoesNotCopyUnderlyingClassNames(){
        assertEquals(SsoRpcResources.StartupFailureClass.ILLEGAL_ARGUMENT,SsoRpcResources.startupFailure(SsoRpcResources.StartupStage.ACTIVE_ORIGIN_VALIDATE,new IllegalArgumentException("private")).failureClass());
        assertEquals(SsoRpcResources.StartupFailureClass.NULL_POINTER,SsoRpcResources.startupFailure(SsoRpcResources.StartupStage.MODEL_PREPARE,new NullPointerException("private")).failureClass());
        assertEquals(SsoRpcResources.StartupFailureClass.SECURITY,SsoRpcResources.startupFailure(SsoRpcResources.StartupStage.SERVER_OPEN,new SecurityException("private")).failureClass());
    }
}
