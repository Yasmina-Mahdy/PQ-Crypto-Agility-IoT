# Generates the known-answer values used by tb_gcm_w1.v (AES-256-GCM, pycryptodome).
# Run: python gen_kat.py   -> prints Verilog assignments to paste into tb_gcm_w1.v
from Crypto.Cipher import AES
key = bytes(range(0x00, 0x20))
iv  = bytes.fromhex("cafebabefacedbaddecaf888")
aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")      # 20 bytes
pt  = bytes((7 * i + 3) & 0xFF for i in range(37))                   # 37 bytes, partial last block
c = AES.new(key, AES.MODE_GCM, nonce=iv); c.update(aad); ct, tag = c.encrypt_and_digest(pt)
pt1 = bytes(range(0x40, 0x50))                                        # register mode: one block, no AAD
c = AES.new(key, AES.MODE_GCM, nonce=iv); ct1, tag1 = c.encrypt_and_digest(pt1)
def w(b): return ", ".join("32'h%s" % b[i:i+4].hex() for i in range(0, len(b), 4))
def lanes(b):  # AXIS beats, byte i of the buffer in tdata[8i+7:8i]
    b = b + bytes(-len(b) % 16)
    return ["128'h%s" % b[i:i+16][::-1].hex() for i in range(0, len(b), 16)]
print("// key words  :", w(key)); print("// nonce (J0) :", w(iv + b"\0\0\0\1"))
print("// pt1        :", w(pt1)); print("// ct1        :", w(ct1)); print("// tag1       :", w(tag1))
print("// stream in  :", lanes(aad) + lanes(pt))
print("// stream out :", lanes(ct) + lanes(tag))
