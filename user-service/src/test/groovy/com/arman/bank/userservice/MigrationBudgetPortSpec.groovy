package com.arman.bank.userservice

import com.arman.bank.userservice.application.*
import com.arman.bank.userservice.domain.*
import spock.lang.Specification

class MigrationBudgetPortSpec extends Specification {
    def 'budget overloads retain existing single-method port implementations'() {
        given:
        def stage=MigrationBaseline.stage(MigrationBaselineSpec.stage())
        MigrationDecisionPort decisions={ value -> [migration_id:value.text('migration_id')] } as MigrationDecisionPort
        def seen=[]
        MigrationPublicationEvidencePort evidence={ first,second -> seen << [first,second];throw new IllegalStateException('synthetic') } as MigrationPublicationEvidencePort
        expect:
        decisions.decision(stage,1L).migration_id==stage.text('migration_id')
        when:
        evidence.evidence(stage,stage,1L)
        then:
        thrown(IllegalStateException)
        seen==[[stage,stage]]
    }
}
