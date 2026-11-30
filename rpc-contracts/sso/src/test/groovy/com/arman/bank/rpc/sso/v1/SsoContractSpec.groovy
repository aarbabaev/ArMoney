package com.arman.bank.rpc.sso.v1
import spock.lang.Specification
import com.google.protobuf.Descriptors
class SsoContractSpec extends Specification {
 def 'only three unary observations with explicit scalar presence and no generic payload'(){
  expect:
  SsoContract.descriptor.dependencies.empty
  SsoContract.descriptor.services*.methods.flatten()*.name == ['ObserveEnrollment','ObserveCodeSession','ObserveMigrationReadiness']
  SsoContract.descriptor.services*.methods.flatten().every { !it.clientStreaming && !it.serverStreaming }
  SsoContract.descriptor.messageTypes*.fields.flatten().every { !it.mapField && !it.repeated && it.type != Descriptors.FieldDescriptor.Type.BYTES }
  SsoContract.descriptor.messageTypes*.fields.flatten().findAll { it.javaType != Descriptors.FieldDescriptor.JavaType.MESSAGE }.every { it.hasPresence() }
 }
 def 'false and null remain different from absent while additive fields survive round trip'(){
  given:
  def bytes=java.util.HexFormat.of().parseHex('2800a00601')
  def value=EnrollmentFacts.parseFrom(bytes)
  expect:
  value.hasEnabled() && !value.enabled
  !EnrollmentFacts.defaultInstance.hasEnabled()
  value.toByteArray()==bytes
  value.unknownFields.hasField(100)
  NullableText.newBuilder().setNullValue(true).build().valueCase==NullableText.ValueCase.NULL_VALUE
  NullableText.defaultInstance.valueCase==NullableText.ValueCase.VALUE_NOT_SET
  !MigrationRequest.defaultInstance.hasPurpose()
 }
}
