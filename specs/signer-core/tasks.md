Status: BASELINE
Owner: cloistr-signer
Tier: b
Signed-requirements: pending (baseline of current behaviour, card app-pass)

# Signer core: tasks

Rule: an item is checked ONLY with an `Evidence:` line.

- [ ] T0. Operator signs this baseline (requirements.md R1-R41, design.md).
- [ ] T1. R2: test that a second delivery of the same event id (another relay) is not processed.
- [ ] T2. R3: test NIP-44 first, NIP-04 fallback, and the response mirroring the request's scheme.
- [ ] T3. R4: test `unknown method` and the `ping`/`get_relays` results.
- [ ] T4. R10: signer-level test that an expired grant answers "grant expired" and is never served as a new client.
- [ ] T5. R11: signer-level test that `connect` with a valid bunker secret mints a `*` grant, a reused or expired secret falls through; bunker-secret storage test on memory/SQLite.
- [ ] T6. R12: behavioural test (replacing the source scan in `autoapprove_test.go`) that an unknown client with approval off is answered "unauthorized".
- [ ] T7. R13: test the approval timeout path ("authorization timeout", pending row deleted).
- [ ] T8. R40: deny and one-time approve on another replica are dropped and time out. DECISION FOR THE OPERATOR (approval flow): route approve/deny to the holding replica, or record it as intended.
- [ ] T9. R30/R40: test admin DM approve/deny when the pending request is on another replica.
- [ ] T10. R33: test `/health/ready` 503 with no relay connected.
- [ ] T11. R35: test NIP-46 `sign_event` on a `frost_user` key reaches `handleFrostUserSignEvent`, including the no-token and no-listener errors.
- [ ] T12. R7: pin `batch_sign` behaviour on `frost_user` keys.
- [ ] T13. R36: confirm and test whether server FROST keys get NIP-46 answers.
- [ ] T14. R37: test that audit has no durable backend and `/api/v1/audit` is per replica.
- [ ] T15. R1/R3: test `sendResponse` relay order and first-success stop.
- [ ] T16. R26: HTTP-level tests for the passkey begin/finish handlers.
- [ ] T17. R32: tests for the SPA route guards in `ui/src/App.tsx`.
