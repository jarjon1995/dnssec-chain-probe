import json, base64, hashlib, subprocess
def doh(n,t):
    return json.loads(subprocess.run(["curl","-s","--max-time","20",
      f"https://dns.google/resolve?name={n}&type={t}&do=true"],capture_output=True,text=True).stdout)
def keytag(rdata):  # RFC 4034 App B
    ac=0; f=0
    for b in rdata:
        ac += b if f else (b<<8)
        f ^= 1
    ac += (ac>>16)&0xFFFF
    return ac & 0xFFFF
def wire(n):
    b=b""
    for l in n.rstrip(".").split("."):
        if l: b+=bytes([len(l)])+l.lower().encode()
    return b+b"\x00"
d=doh("example.com","DS")["Answer"][0]["data"].split()
pub_tag, algo, dtype, pub_dig = int(d[0]), int(d[1]), int(d[2]), d[3].upper()
print("published DS -> key_tag",pub_tag,"algorithm",algo,"digest_type",dtype)
for a in doh("example.com","DNSKEY")["Answer"]:
    if a["type"]!=48: continue
    fl,pr,al,b64=a["data"].split(" ",3)
    pk=base64.b64decode(b64)
    rdata=bytes([(int(fl)>>8)&0xFF,int(fl)&0xFF,int(pr),int(al)])+pk
    tag=keytag(rdata); dig=hashlib.sha256(wire("example.com.")+rdata).hexdigest().upper()
    mark = "  <== the key the DS names" if tag==pub_tag else ""
    print(f"  key_tag {tag} alg {al} KSK-flag {bool(int(fl)&1)} digest_matches_published {'yes' if dig==pub_dig else 'no'}{mark}")
