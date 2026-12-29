Status: REQUIREMENTS DRAFT
Owner: cloistr-signer
Tier: c
Signed-requirements: pending (operator)
Signed-design: pending (operator)

# Approve and Deny reach the request they answer

Source: signer app pass 2026-12-29 (signer-core R40), via cloistr-orchestrator.

The signer runs as two copies. When an app asks for something that needs your
approval, the request waits on the copy that received it. Today, if your
Approve or Deny reaches the OTHER copy, it is lost: the app waits 60 seconds
and is told "authorization timeout". Only "Approve and remember" gets through,
because it saves a grant both copies can see.

## Requirements

- R1. Approve or Deny on any copy reaches the copy where the request waits.
- R2. The button answers success only once that copy has really taken the
  decision; if it could not be delivered, or the request is no longer
  waiting, the answer is a plain error saying so.
- R3. A decision counts once. A second decision for the same request is
  refused, and a Deny always wins over an Approve that arrives after it.
- R4. Only the key's owner can decide (no change to who may approve).
- R5. Delivery uses the existing sealed, single-hop, replay-protected forward
  between copies; no new secret.
- R6. A one-time Approve never turns into a saved grant; only "remember" saves
  one, exactly as today.
- R7. Admin DM approve/deny takes the same path.
- R8. Done = a two-copy test, failing today: a request waits on copy A, Deny
  and one-time Approve are sent to copy B, the app gets "request denied" or
  its signature at once, never the timeout; plus R2, R3 and R6 cases.

## Design (short)

The waiting request records which copy holds it (its forward address) in the
shared pending row. Approve/Deny on a copy without the request forwards the
decision to that copy over the existing forward; the holder applies it to the
waiting request and answers whether it took it. The waiting request closes on
the first decision, so later ones are refused.
