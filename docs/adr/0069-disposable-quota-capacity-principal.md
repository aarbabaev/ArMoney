# ADR 0069: Disposable quota capacity principal

Status: Accepted for the integration candidate; independent source and runtime
verification remain required.

## Context

The capacity probe invokes the unchanged production quota Lua script, which
updates window state and owner counters. The fixture observer deliberately lacks
those write permissions. Granting it script invocation does not grant the
commands executed by the script.

## Decision

Give only the disposable capacity probe a separate Redis AUTH principal and
private password/configuration. Admit this role explicitly in the existing
quota client; ordinary quota observations continue to require the observer role.
Mount the capacity configuration read-only only into the QA probe.

Restrict its key patterns to the three literal production script keys:
`armoney:quota:v1:meta`, `armoney:quota:v1:state`, and
`armoney:quota:v1:owners`. Allow only AUTH, TIME, HGET, HMGET, HLEN, PTTL, TYPE,
EVALSHA, SCRIPT EXISTS, HSET, HINCRBY and DEL. Keep the production generator,
observer/admin ACLs and Lua bytes unchanged. Do not grant script loading,
configuration, ACL management or arbitrary-key access.

## Consequences

This principal can write the admitted keys directly; its permissions are not
bound to a script hash. It is a disposable technical fixture authority, never a
production observer or proof of an authenticated customer's identity. Capacity
owners remain synthetic HMAC values. Preserve the real window, 4096-owner
capacity, 4097th-owner denial and retained-owner assertions without resetting
counters or weakening success predicates.

Independent checks must verify role separation, exact permissions and unchanged
production inputs. Actual isolated Redis execution and the complete Full receipt
remain required before claiming runtime acceptance.
