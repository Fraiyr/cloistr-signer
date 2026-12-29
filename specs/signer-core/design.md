Status: BASELINE
Owner: cloistr-signer
Tier: b
Signed-requirements: pending (baseline of current behaviour, card app-pass)

# Signer core: design

## Module map (origin/master @ 228b8ff)
- `cmd/signer/main.go`: wiring: config, storage (memory/sqlite/postgres), Dragonfly session wrapper, discovery, audit, Vault, signer, claimer, API and web, metrics, admin DMs, distributed FROST, cover traffic, forward listener, drain-then-shutdown.
- `internal/signer`: the NIP-46 engine: per-key subscriptions, intake, permission and approval, method handlers, responses, admin notifications, FROST-user cosign, key restorer, ECDH tag.
- `internal/nostr`: relay client, `KeyRelayManager` (one NIP-42-authenticated connection set per key), DM listener.
- `internal/storage`: Storage interface; memory, SQLite and Postgres backends.
- `internal/claim` (Dragonfly exactly-once), `internal/sessionstore`, `internal/keyloc`, `internal/ratelimit`.
- `internal/crypto`, `internal/vault`, `internal/seal`; `internal/auth`, `internal/authguard`.
- `internal/api` (HTTP API), `internal/web` (SPA embed or templates), `ui/` (React SPA, `frost-wasm`).
- `internal/admin`, `internal/audit`, `internal/frost`, `internal/proxy`, `internal/bunker`, `internal/nip05`, `internal/nip89`, `internal/discovery`, `internal/metrics`.

## Request flow
1. Relay to connection: `Signer.Start` subscribes kind 24133 `#p=<key>` per key through `KeyRelayManager`; events reach `handleEventWithRelay`.
2. Intake (`signer.go:630-718`): tags, size, id, dedup, own-key and target checks; `claimer.Coordinate(eventID)` runs the work on one replica.
3. Decrypt (`:724-806`): NIP-44 then NIP-04; `GetPermission(key, client)`.
4. Policy (`processRequest :810-930`): grant present (method check, then approval flag), expired ("grant expired"), or none (bunker-secret connect mints a grant; else approval queue or "unauthorized").
5. Queue (`handlePendingApproval`, `waitForAuthorization`): PendingRequest row, admin DM, then wait on the in-memory channel or a 2 s grant poll until the timeout.
6. Sign (`handleRequest :1055-1176`): policy usage, proxy forwarding, method dispatch, metrics, audit.
7. Respond (`sendResponse :2172-2293`): encrypt with the request's scheme, sign kind 24133, publish through the key's relays, then the source relay, first success wins.

```
 relay --24133 #p--> KeyRelayManager[key] --> handleEventWithRelay
                                               | size/id/dedup/target
                                               v
                                   claim.Coordinate (Dragonfly NX)
                                               v
                               decrypt (NIP-44 | NIP-04) + grant lookup
                                               v
                       processRequest: grant? expired? bunker secret?
                           | allowed            | approval needed
                           v                    v
                     handleRequest <---- PendingRequest + admin DM
                     (proxy|local|FROST-user)   (chan | 2s grant poll | timeout)
                           v
                     sendResponse --> key relays, then source relay
```

## Key availability
Server-held `enc:` keys load at start and on demand on any replica. User-held `pbk`/`vault` keys live only in the memory of the replica where the user signed in or a seal restored them; HTTP flows forward to that replica through keyloc, or answer `key_locked`.

## Known asymmetries (baseline, not fixes)
- Deny and one-time approve do not cross replicas (R40, verified by reading).
- `batch_sign` skips the FROST-user path (R7).
- Server FROST keys subscribed but not answered over NIP-46 (R36, unverified).
- Audit is per-replica memory plus stdout (R37).
- Policy API retired but `checkPolicyUsage` still enforced (R15).
