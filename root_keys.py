"""Print the root zone's signing keys and their key tags, computed here.

Known-answer test: ICANN's KSK-2024 has key tag 38696. If this script does not
report 38696 among the KSK-flagged keys, the key-tag implementation is wrong -
a wrong implementation produces equally tidy five-digit numbers and warns
about nothing. See README.md for the bug this caught.
"""
import base64
import json
import subprocess

KSK_2024 = 38696


def doh(name: str, rtype: str) -> dict:
    out = subprocess.run(
        ["curl", "-s", "--max-time", "20",
         f"https://dns.google/resolve?name={name}&type={rtype}&do=true"],
        capture_output=True, text=True).stdout
    return json.loads(out)


def keytag(rdata: bytes) -> int:
    """Key tag per RFC 4034 Appendix B. The 16-bit carry is folded exactly
    ONCE; folding it twice under a 32-bit mask is the classic error and shifts
    every tag by ~66."""
    ac = 0
    # rdata is read as big-endian 16-bit words: the first byte is the HIGH byte.
    hi = True
    for byte in rdata:
        ac += (byte << 8) if hi else byte
        hi = not hi
    ac += (ac >> 16) & 0xFFFF
    return ac & 0xFFFF


def main() -> None:
    answer = doh(".", "DNSKEY")
    print("authentic data flag:", answer.get("AD"))
    tags = []
    for rec in answer.get("Answer", []):
        if rec["type"] != 48:
            continue
        flag, protocol, algorithm, b64 = rec["data"].split(" ", 3)
        pubkey = base64.b64decode(b64)
        flag_i = int(flag)
        rdata = bytes([(flag_i >> 8) & 0xFF, flag_i & 0xFF,
                       int(protocol), int(algorithm)]) + pubkey
        tag = keytag(rdata)
        tags.append(tag)
        role = "KSK" if flag_i & 1 else "ZSK"
        print(f"  key tag {tag:>5}  alg {algorithm}  {role}  "
              f"bits {8 * len(pubkey)}")
    print(f"expected KSK-2024 tag {KSK_2024}: "
          f"{'FOUND' if KSK_2024 in tags else 'MISSING'}")


if __name__ == "__main__":
    main()
