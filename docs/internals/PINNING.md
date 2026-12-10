# Certificate Pinning Decision Policy

`lib/vtls/pin_fail.c` turns a backend's pinned public key result into a single,
fail-closed decision for the network layer. Backends that already compare a
public key call `Curl_pin_peer_pubkey()`; callers that have pin validity or a
verification deadline call `Curl_pin_peer_pubkey_ex()`.

## Outcomes

Only `CURL_PIN_VERIFY_OK` can produce `CURL_PIN_ALLOW`. The pin must also be
inside its configured validity window and the verification deadline must not
have passed.

| Input | Action |
| --- | --- |
| verification passed, pin valid | allow |
| public key mismatch | reject |
| pin expired or not yet valid | reject |
| verification unavailable | reject |
| verification timeout or deadline reached | reject |
| invalid policy or missing decision storage | reject |

Rejection is reported in the returned `CURLcode`, in the optional
`Curl_pin_decision`, and in the aggregate counters available through
`Curl_pin_fail_get_stats()`.

The opaque legacy entrypoint `Curl_pin_peer_pubkey()` records rejected checks,
but keeps its successful path free of observability writes. Callers that also
need allow counters use `Curl_pin_peer_pubkey_ex()` or
`Curl_pin_fail_handle()`.

## Bounds and concurrency

The component performs no I/O and no allocation. Its state is a fixed set of
saturating counters; it stores no hostname, certificate, pin, or per-request
entry. The complete state is checked at compile time to fit in
`CURL_PIN_FAIL_STATE_BYTES`, so memory use cannot grow with request volume or
the number of distinct peers.

Counter updates and snapshots are protected by the libcurl thread abstraction.
The critical section only increments or copies a few integers, so the decision
path remains constant-time and does not perform hashing work twice.
