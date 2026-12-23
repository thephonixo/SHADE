# S.H.A.D.E — Operational Security Guide (for users in censored countries)

This guide is about the parts of your safety that NO software can provide. Read it once, calmly,
in a safe place. It is written for a journalist or an activist inside a country like Iran, facing
a state adversary with DPI, national-internet (whitelist) switching, and street-level power.

---

## 1. The honest map: what protects you from what

| The regime's tool | What stops it |
|---|---|
| Reading your messages | E2EE (X3DH + Double Ratchet). Content is safe even if every server is seized. |
| Learning WHO talks to WHO | Sealed sender + mailbox-through-relay + two-hop + cover traffic. Metadata is *hardened*, not *impossible*. |
| Joining your IP to your identity | **Ghost mode (v29)**: no announce, no IP on cards/envelopes/disk, every identity-coupled request rides 1-2 random relays, and a seized device holds no friend's IP either. |
| Blocking your tracker | Many trackers + bridges + PEX + LSD + **mesh (v29): the relays trade relay lists AND tracker codes among themselves.** |
| Fingerprinting/blocking the protocol | **TLS camouflage (v28)**: the wire looks like ordinary HTTPS. |
| National internet (whitelist) | In-country bridges (below), LSD mesh, **mesh gossip (v29)**, sneakernet, satellite. |
| Total shutdown | LSD mesh on LAN + sneakernet (USB) + satellite uplink. |
| Confiscating your device | RAM-only mode, duress password, panic wipe, screen lock, **ghost (v29: no IPs stored at all)**. |
| Interrogating YOU | Nothing technical. Your behavior is the last line. |

No single switch makes you safe. Layers matter because every layer can die independently.

**v30: all of this is now the default, and every user is a relay. v33: it is the RULE - ghost and
hive are mandatory, the opt-out switches no longer exist.** Hive, ghost, mesh, two-hop and cover traffic start ON.
Your computer carries other people's sealed mail under a throw-away relay key; your own chat never touches that relay.
What it costs you: your IP is visible as "a SHADE relay" (never as "this person"). If merely running a relay is
dangerous where you live, put Tor/a VPN underneath (Settings -> Tor): behind a tunnel there is no listening socket,
so you carry no one's traffic. Also new: the two-hop chain is now really
sealed - before v30 the first relay could read the request next to your IP.

**The two v29 switches, in one paragraph.** *Ghost* is the "an IP is not a
person" rule (v33: pinned on for everyone - it is not a switch any more): the tracker never sees your IP next to
anything that belongs to you - no announce, every mailbox / channel / chunk request rides one or two random relays,
and your card carries no address at all. The cost: you are unreachable by design (mail finds you through the relays'
mailboxes) and the very first start needs one relay or bridge to bootstrap. *Mesh* (`--mesh` /
Settings) is the blackout switch: relays keep trading relay lists, tracker codes and sealed mail
with several peers per round, always - when the national internet cuts every tracker, the swarm
rebuilds its own directory from any one live relay. For Iran, ghost is already on (the **journalist**
preset bundles its extras with it) and every user is a hive relay, so the swarm always has mailboxes;
what it still needs is at least one DIRECTLY REACHABLE relay - a VPS/bridge, or any friend whose
router opened a port (UPnP): a swarm where everyone sits behind NAT falls back to self-held mail
and waits for the recipient to fetch.

## 2. Stylometry — the trap nobody warns you about

**Encryption hides WHAT you write. It cannot hide THAT you write, WHEN you write, or HOW you write.**

A state analyst never needs to break the cipher if they can answer:
- "Who posts to this channel every night between 23:00 and 01:00?"
- "Who uses `؛` (Persian semicolon) exactly like this, misspells the same words, starts messages with the same greeting?"
- "Whose writing got angrier after the news event the channel posted about?"

Three or four such features are enough to deanonymize an author — this is standard forensic
linguistics, and regimes practice it.

What you can actually do:
1. **Vary your hours.** Do not become the "11 pm writer". Post at random, different times.
2. **Vary your style deliberately.** Change punctuation habits, greetings, sentence length
   between identities. Never reuse a distinctive phrase across identities.
3. **Never paste your own old (attributed) text through a new identity.** Old text is the
   fingerprint database they compare against.
4. **Separate devices where possible.** A device used ONLY for the anonymous identity leaks no
   cross-contamination from your real accounts.
5. **Never log in to your real accounts from the same device/network/session** as the anonymous one.

Cover traffic (v26) protects your connection timing, not your writing habits. Both matter; they
protect different things.

**v31 adds two levers on the software side of this section — do not confuse them with the
human work above, which nothing can automate:**
- **Anonymous send delay (Settings → "Anonymous send delay for channels", default 45 s).**
  Your post is published only after a random wait. "The journalist typed at 21:47" and "a post
  hit the trackers at 21:47" stop matching — every post could equally have been written up to
  45 seconds earlier (60+ in Journalist mode). This defeats the timing join, NOT stylometry:
  your *writing style* is still yours, and hours/cadence advice above still applies.
- **The channel is now self-verifying.** Every post is hash-chained to the previous one inside
  its signature, and key hand-overs are signed by both keys. If the channel you read suddenly
  shows ⚠ chain mismatch, ⚠ missing posts, or a key hand-over you never heard about — treat the
  channel as COMPROMISED until verified out-of-band (a signed note in the channel itself is NOT
  out-of-band: the thief holds the pen). Agree on a human verification ritual with your readers
  in advance: a recurring phrase IN the posts (rotating, memorable), a second channel that
  mirrors the hand-over count, or a trusted human re-sharing the new code.

## 3. Daily operational discipline

- **Screen lock + RAM-only for sensitive sessions.** `--journalist` (or Settings → Journalist
  mode) turns on RAM-only + cover + two-hop together. When the session ends, nothing is on disk.
- **Know your three passwords before you need them:** the real one, the duress one (Settings →
  Duress password), and the story that goes with the duress one. Decide NOW what you will say.
- **Panic wipe is for the moment of seizure.** It destroys the state file, both slots, and every
  download, then quits. Practice the path to the button once. Do not practice it while being
  watched the first time.
- **Cards are identities.** A card pasted into the wrong hands is an entrance for the person
  holding it. Exchange cards in person or over an already-secure channel; rotate (`/rotate`) if
  a card leaked.
- **Verification numbers exist for a reason.** Compare safety numbers by voice or in person —
  an imposter relay cannot forge them.

## 4. The national internet (whitelist) problem — be honest about it

When the regime switches to whitelist-only routing, **no software can create an international
path that the wires do not physically carry.** Anyone claiming otherwise is selling you
something. What actually works, in order of realistic value:

1. **In-country bridges (v28's TLS camouflage is built for this).** A bridge is just SHADE
   running on a server INSIDE the country, on port 443, with TLS, behind an ordinary-looking
   website. Its traffic is "domestic and normal" to the censor's DPI. The bridge's operator
   shares the bridge line (`host:443#key`) out-of-band. LSD + PEX then rebuild the rest of the
   swarm from that one entrance — that is what the architecture was designed for. **The risk:**
   an in-country bridge is seizable infrastructure. Run it on infrastructure you can afford to
   lose; never keep anything on it (trackers are RAM-only by design — keep that on).
2. **LSD / LAN mesh.** Two devices on the same Wi-Fi/zero-internet network find each other with
   no server at all. In a neighborhood with one connected café, the café is the bridge.
3. **Sneakernet (v28).** Settings → USB mail. A bundle of sealed mail rides a stick across any
   physical checkpoint and enters the network from any node that imports it. Sealed ciphertext
   only — a seized stick is a seized brick.
4. **Satellite (Starlink or similar) as the physical layer.** A satellite terminal ignores the
   national whitelist by construction. Point a bridge at it: one terminal becomes the country's
   entrance. This is hardware, not software — budget for it, hide it, and know the legal risk
   of possessing it.

## 5. If your device is taken

- If you had time: panic wipe. Then there is nothing to find.
- If you did not: give the duress password. The decoy opens — a boring everyday chat. Act
  annoyed that they're wasting your time. **Never** volunteer that a decoy exists; never act
  relieved when it opens.
- The state file cannot prove there is a second slot to a casual examiner, but a forensic lab
  CAN detect the two-slot format. The decoy buys you the first critical hours, not a trial
  defense. RAM-only sessions (nothing on disk at all) are stronger; use them when the risk of
  seizure is real rather than theoretical.
- Faraday bag / full power-off before crossings beats every software feature.

## 6. What we will never be able to promise

- We cannot hide that you use the internet, or when, or how much.
- We cannot protect a device with malware already on it (keyloggers see your passwords —
  including the duress one). Compromise a device, assume all of its past sessions burned.
- We cannot stop the regime from arresting people and leaning on them. Compartmentalize: your
  contact list is the most dangerous data you hold, and it lives only on your device — keep it
  small.
- We cannot cross a physically closed network without a physical path (bridge, mesh, stick, or
  satellite). Plan for that day before it comes.

---

*Technical details of every feature mentioned here are in README.md. This file is for the
human layer — which is the one that actually decides outcomes.*
