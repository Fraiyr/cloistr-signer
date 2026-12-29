Status: REQUIREMENTS DRAFT
Owner: cloistr-signer
Tier: c
Signed-requirements: pending (operator)
Signed-design: pending (operator)

# Approve and Deny reach the request they answer: tasks

Rule: an item is checked ONLY with an `Evidence:` line.

- [ ] T1. Operator signs R1-R8.
- [ ] T2. Two-copy fail-first test (R8).
- [ ] T3. Holder recorded on the pending row; decision forwarded over the existing forward (R1, R5).
- [ ] T4. Success only when the holder took it; once only; deny wins (R2, R3).
- [ ] T5. One-time approve never saves a grant; admin DM on the same path (R6, R7).
- [ ] T6. Audit; no merge before the signature.
