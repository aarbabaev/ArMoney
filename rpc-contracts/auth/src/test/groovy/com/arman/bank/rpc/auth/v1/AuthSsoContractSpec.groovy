package com.arman.bank.rpc.auth.v1
import spock.lang.Specification
class AuthSsoContractSpec extends Specification {
    def 'frozen nine unary bridge methods use typed messages and no map JSON or opaque byte tunnel'(){
        expect:
        AuthSsoContract.descriptor.services.first().methods*.name==['Enroll','EnrollmentStatus','IssueChallenge','ConsumeChallenge','WriteLoginProof','ResolveLoginProof','StageCodeIntent','LookupCodeIntentKey','ConfirmCodeIntent']
        AuthSsoContract.descriptor.services.first().methods.every{!it.clientStreaming&&!it.serverStreaming}
        AuthSsoContract.descriptor.messageTypes.every{message->message.fields.every{!it.mapField&&it.type.toString()!='BYTES'&&(it.repeated||it.hasPresence())}}
        AuthSsoContract.descriptor.enumTypes.every{it.values.first().number==0&&it.values.first().name.endsWith('UNSPECIFIED')}
        AuthSsoContract.descriptor.enumTypes.find{it.name=='AuthSsoEnrollmentState'}.values.every{!it.name.contains('ACTIVE')}
    }
    def 'nullable discriminator distinguishes absent from explicit null and retains additive false presence'(){
        expect:
        AuthSsoNullableText.defaultInstance.valueCase==AuthSsoNullableText.ValueCase.VALUE_NOT_SET
        AuthSsoNullableText.newBuilder().setNullValue(true).build().valueCase==AuthSsoNullableText.ValueCase.NULL_VALUE
        !AuthSsoProofWrite.defaultInstance.hasEventId()
        when:
        byte[] bytes=HexFormat.of().parseHex('3800a00601')
        def value=AuthSsoEnrollment.parseFrom(bytes)
        then:
        value.hasPhoneVerified()&&!value.phoneVerified
        value.unknownFields.hasField(100)
        value.toByteArray()==bytes
    }
    def 'explicit missing cases are distinct and lookup preserves typed candidate order'(){
        expect:
        [AuthSsoRejectionCode.SSO_PROOF_MISSING,AuthSsoRejectionCode.SSO_INTENT_MISSING,AuthSsoRejectionCode.SSO_CONFIRMATION_MISSING]*.number.toSet().size()==3
        AuthSsoProofWrite.descriptor.fields*.name==['command_id','code_digest','code_key_id','issuer','subject','client_id','user_session_id','authentication_session_id','issued_at','expires_at','kind','event_id','password_authenticated_at']
        AuthSsoLookupRequest.descriptor.findFieldByName('candidates').messageType==AuthSsoKeyCandidate.descriptor
    }
}
