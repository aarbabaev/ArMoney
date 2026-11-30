# Private Kafka wire contract v1

`message.schema.json` describes the service-owned wire shapes in
[the Saga contract](../../../docs/kafka-saga-contract.md). The JSON files are
synthetic compatibility fixtures, not evidence of a successful financial posting.
Payment and Ledger test their own serializers/parsers against these files without
depending on another service's implementation or domain classes.

Runtime checks additionally enforce record-size/depth/UTF-8/duplicate-key limits,
record-key and payment/Saga identity equality, distinct accounts, and durable
event-byte hashes and command/correlation/causation matching. JSON Schema cannot
establish those database, authorization or accounting guarantees. Additive fields
are allowed; unknown message types, enum values and schema versions are not.

The outbox retains original bytes for retries. Hashing is over those exact bytes,
not a newly serialized or normalized representation. A repeated event identifier
with different bytes is an integrity incident. Terminal payment state requires
the existing authoritative Ledger confirmation boundary.

Real PostgreSQL, Kafka, broker-failure and multi-instance acceptance remain
separate from these wire fixtures.
