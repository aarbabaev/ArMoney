package com.arman.bank.sso.acceptance;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
final class PrimaryAuthReadinessProbeTest {
    @Test void onlyExactReadyStatusSucceeds(){
        for(int status=100;status<=599;status++)assertEquals(status==200,PrimaryAuthReadinessProbe.readyStatus(status));
    }
    @Test void callerCannotSupplyUrlOrUnboundedBudget(){
        for(String[] args:new String[][]{{},{"http://private.invalid"},{"0"},{"120001"},{"1","other"}})
            assertThrows(IllegalArgumentException.class,()->PrimaryAuthReadinessProbe.main(args));
    }
}
