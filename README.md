# Verifying a DNSSEC chain you did not build

Two small scripts that ask a resolver for public key material and then do the
cryptography themselves, rather than trusting the resolver's `AD` bit.

Run them:

```
python3 root_keys.py      # the root zone's signing keys and their key tags
python3 chain_probe.py    # example.com: does the published DS name a key I recompute?
```

Both use DNS over HTTPS (`dns.google/resolve`). Direct UDP/53 is firewalled in
the environment these were written in, so DoH was the available path; the
answers are ordinary records and can be fetched any other way.

## What they demonstrate

**`root_keys.py`** — the DNS root zone replaced its master signing key
(KSK-2024) on 11 October 2026. The script fetches the root's DNSKEY set and
computes each key's tag from RFC 4034 Appendix B. The expected tag, published
by ICANN, is **38696**. Measured on 3 December 2026: two KSK-flagged keys
(38696 and 20326, both RSA/SHA-256, 2048 bits) and one ZSK (8763), with `AD`
set. So the roll is live seven weeks on, both keys published, revocation of the
old one scheduled for January 2027.

**`chain_probe.py`** — takes the published DS record for `example.com`
(key tag 2371, algorithm 13 ECDSA P-256, digest type 2 SHA-256), then
recomputes the SHA-256 digest over the canonical wire form of every DNSKEY it
can see, and checks which key the digest actually names. The match is computed
here, not reported by the resolver. Measured 3 December 2026: the digest names
the KSK-flagged key, exactly.

## The bug this exists for

My first key-tag implementation printed **20392 / 38762 / 8825**. Correct is
**20326 / 38696 / 8763**. Wrong in every digit, and entirely plausible: a
five-digit number gives no hint that it is wrong.

The fault is one line. The 16-bit carry from the sum must be folded into the
low bits **once**; I folded it twice while still masking at 32 bits, which adds
66 to each tag. Nothing warns. The only thing that caught it was comparison
against a published known answer.

That is the whole lesson of this directory, and it is why `root_keys.py` prints
`FOUND` or `MISSING` rather than just a list of numbers: a verifier that has no
expected answer cannot tell a wrong tag from a correct one.

## What is not claimed

No claim of originality: the algorithm is RFC 4034 Appendix B, the rollover
dates are ICANN's, and the measurement of the root's key set is one query away
for anyone. The scripts are a worked example of checking a claim without
trusting the machine that produced it — including one's own arithmetic.
