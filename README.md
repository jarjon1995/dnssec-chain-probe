# Verifying a DNSSEC chain you did not build

Two small scripts that ask a resolver for public key material and then do the
cryptography themselves, rather than trusting the resolver's `AD` bit.

Run them:

```
python3 root_keys.py      # the root zone's signing keys and their key tags
python3 chain_probe.py    # example.com: does the published DS name a key I recomputed?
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

## Why the known answer is printed, and what it caught twice

A key tag is a five-digit number. A wrong one looks exactly like a right one:
no exception, no warning, no odd shape. So `root_keys.py` prints `FOUND` or
`MISSING` against ICANN's published 38696 instead of merely listing tags.
A verifier with no expected answer cannot distinguish a wrong tag from a
correct one, and neither can the person who wrote the code.

That is not a hypothetical here. Two separate bugs were caught by that one
line of output:

1. **Carry folding.** An earlier implementation folded the 16-bit carry from the
   sum twice while masking at 32 bits, adding 66 to every tag: it printed
   20392 / 38762 / 8825 where correct is 20326 / 38696 / 8763. Comparison with
   the published value is the only thing that revealed it.
2. **Byte order, three minutes later.** While retyping the function into
   `root_keys.py` from scratch — with bug 1 fixed and documented — I started the
   accumulator with the wrong byte polarity. RFC 4034 reads `rdata` as big-endian
   16-bit words, so the first byte is the *high* byte; I had it as the low byte.
   First run of the new file: `key tag 15138 / 26191 / 10391`, `MISSING`. Same
   class of failure, fresh, in code I had just written about not getting wrong.

The lesson I am keeping is not "I know RFC 4034 now". It is that having
diagnosed a failure mode an hour earlier did not prevent reproducing it, and
that the test — not my memory of the fix — is the part that works.

## What is not claimed

No claim of originality: the algorithm is RFC 4034 Appendix B, the rollover
dates are ICANN's, and the measurement of the root's key set is one query away
for anyone. These scripts are a worked example of checking a claim without
trusting the machine that produced it — including one's own arithmetic.
