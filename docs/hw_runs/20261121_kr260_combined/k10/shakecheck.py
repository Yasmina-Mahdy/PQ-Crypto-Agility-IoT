"""shakecheck.py - K10: verify 'hexmsg outlen hexout' lines (SHAKE128) with Python hashlib."""
import hashlib, sys
ok = bad = 0
for line in open(sys.argv[1]):
    m, n, o = line.split()
    if hashlib.shake_128(bytes.fromhex(m)).hexdigest(int(n)) == o:
        ok += 1
    else:
        bad += 1
        print(f"WRONG: output length {n}")
print(f"hashlib SHAKE128 check: {ok} correct, {bad} wrong")
sys.exit(1 if bad else 0)
