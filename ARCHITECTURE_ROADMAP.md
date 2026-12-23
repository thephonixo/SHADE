# S.H.A.D.E Architecture Roadmap (`v1.02`)

This document outlines two future protocol upgrades deliberately **staged for post-`v1.02` CI/interop work** rather than added without live compiler verification in this release. Existing `v1.01` wire compatibility (`X3DH`, `Double Ratchet`, `Sealed Sender`, `Noise_XX_25519_ChaChaPoly_SHA256`, `webpki-roots`) remains 100% intact.

## 1. SimpleX-Style Dual Unidirectional Queues
- **Goal:** Remove shared symmetric mailbox identifiers so observers cannot correlate incoming and outgoing traffic for a contact pair.
- **Design:**
  - Replace each contact's single `box` / `my_box` pair with two independent, rotatable queue tokens (`tx_queue_id`, `rx_queue_id`) negotiated inside an encrypted `X3DH` control envelope.
  - Each queue authenticates fetches with its own ephemeral Ed25519 read key and supports automatic rotation every `N` messages or `T` days.
  - Keep fallback compatibility for legacy `v1.01` mailboxes during transition.

## 2. Group Messaging Migration to OpenMLS (RFC 9420)
- **Goal:** Replace pairwise Double Ratchet fan-out in large groups with tree-based `O(log N)` group key agreement (`TreeKEM`).
- **Design:**
  - Gate behind a Cargo feature flag (`--features mls`) using audited `openmls` crates once local CI matrix builds and interop vectors are in place.
  - Require explicit member join/leave consent matching the existing `group_invites` UX (`Accept & Join` / `Decline`).
  - Maintain pairwise Double Ratchet for direct chats and legacy groups until migration completes.
