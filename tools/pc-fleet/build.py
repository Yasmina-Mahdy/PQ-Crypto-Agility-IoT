#!/usr/bin/env python3
"""
Build the PC side of the fleet rig (x86): N device identities in two device builds, the 3 echo servers, and an x86
router gateway (only used by the veth dry run; on the real rig the gateway runs on the board).

  python3 tools/pc-fleet/build.py [--devices 1024] [--flavours small,fast] [--ref origin/main]

  small  the ESP32's wolfCrypt build: the repo's user_settings.h (CURVE25519_SMALL, ED25519_SMALL, fe/ge_low_mem,
         GCM_SMALL), -O1                                   -> rig/device_devNNN_small
  fast   no _SMALL options, fe/ge_operations, GCM_TABLE_4BIT, -O2  -> rig/device_devNNN_fast

Everything is built from a snapshot of --ref (default: the commit the board's rig runs, see docs/L2_EVAL_RUNBOOK.md),
so the device code, the --size option and the gateway's exit statistics match the board. The compiling is done by
the board suite's own tools/l2stats/common.py Rig, with the Makefile's flags (vars.mk), so the device builds are the
same as the e2e suite's "small" and "fast" flavours.

Identities: every device, the echo servers and the x86 gateway are signed by the CA the board's rig gateway trusts
(build/l2s/rig/pki/ca_* on the board, copied once to --ca). The CA's public key is compiled into each binary.

Outputs, under --out (default build/pc-fleet):
  src/            snapshot of --ref (extern/ -> --extern, the already built liboqs / libsodium / oqs-provider)
  rig/            device_devNNN_{small,fast}, server_srv{1,2,3}, gateway, pki/ (identity keys), gen/ (headers)
  rig/build.json  what was built: ref, CA fingerprint, flavours, device count
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
CA_FILES = ("ca_identity_classical.key", "ca_identity_pq.key", "ca_pk_classical.bin", "ca_pk_pq.bin",
            "ca_root_classical.der", "ca_root_pq.der")


def log(m):
    print("[build %s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)


def run(cmd, **kw):
    log("$ " + (cmd if isinstance(cmd, str) else " ".join(cmd)))
    subprocess.run(cmd, check=True, shell=isinstance(cmd, str), **kw)


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def default_extern():
    common = subprocess.run(["git", "-C", REPO, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                            stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    return os.path.join(os.path.dirname(common), "extern")


def snapshot(ref, src, extern):
    want = subprocess.run(["git", "-C", REPO, "rev-parse", ref + "^{commit}"], stdout=subprocess.PIPE, text=True,
                          check=True).stdout.strip()
    mark = os.path.join(src, ".pcfleet_ref")
    if not (os.path.exists(mark) and open(mark).read().strip() == want):
        if os.path.exists(src):
            shutil.rmtree(src)
        os.makedirs(src)
        log("snapshot of %s in %s" % (want[:12], src))
        run("git -C %s archive %s | tar -x -C %s" % (REPO, want, src))
        with open(mark, "w") as f:
            f.write(want + "\n")
    ext = os.path.join(src, "extern")
    if os.path.islink(ext):
        os.unlink(ext)
    elif os.path.isdir(ext):
        shutil.rmtree(ext)                    # git archive leaves empty submodule dirs
    os.symlink(os.path.abspath(extern), ext)
    return want


def make_vars(src):
    out = subprocess.run(["make", "-s", "--no-print-directory", "-C", src, "-f", "Makefile", "-f",
                          os.path.join(HERE, "vars.mk"), "pcfleet-vars"], stdout=subprocess.PIPE, text=True, check=True)
    v = {}
    for line in out.stdout.splitlines():
        k, sep, val = line.partition("=")
        if sep and k and k.replace("_", "").isalnum() and k.upper() == k:
            v[k] = val.strip()
    return v


def seed_pki(ca, pki):
    os.makedirs(pki, exist_ok=True)
    for f in CA_FILES:
        s, d = os.path.join(ca, f), os.path.join(pki, f)
        if not os.path.exists(s):
            sys.exit("missing %s: copy build/l2s/rig/pki/ca_* from the board into %s" % (s, ca))
        if os.path.exists(d):
            if sha(s) != sha(d):
                sys.exit("%s differs from %s: the rig was built under another CA; remove %s and rebuild" % (d, s, pki))
        else:
            shutil.copy2(s, d)
            os.chmod(d, 0o600 if f.endswith(".key") else 0o644)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--devices", type=int, default=1024)
    ap.add_argument("--flavours", default="small,fast")
    ap.add_argument("--ref", default="origin/main", help="commit to build from (the board's rig commit; the published runs used 830de06 on branch staging)")
    ap.add_argument("--out", default=os.path.join(REPO, "build", "pc-fleet"))
    ap.add_argument("--ca", default=None, help="the board rig's CA files (default OUT/board-ca)")
    ap.add_argument("--extern", default=None, help="built deps (default: the main checkout's extern/)")
    ap.add_argument("--rebuild", action="store_true", help="recompile and relink everything")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    ca = os.path.abspath(a.ca or os.path.join(out, "board-ca"))
    src, rig = os.path.join(out, "src"), os.path.join(out, "rig")
    ref = snapshot(a.ref, src, a.extern or default_extern())
    seed_pki(ca, os.path.join(rig, "pki"))
    run(["make", "-s", "-C", src, "ca_tool"])
    env = dict(os.environ, **make_vars(src))
    if a.rebuild:
        env["L2STATS_REBUILD"] = "1"
    # common.Rig builds the gateway + servers once, then the device objects per flavour and one binary per identity
    code = ("import sys; sys.path.insert(0, 'tools/l2stats'); from common import Rig; "
            "Rig(base=%r).build(%d)" % (rig, a.devices))
    flv = [f for f in a.flavours.split(",") if f]
    for f in flv:
        if f not in ("small", "fast", "sodium"):
            sys.exit("unknown flavour %s" % f)
        log("devices 1..%d, flavour %s" % (a.devices, f))
        run([sys.executable, "-c", code], cwd=src, env=dict(env, L2STATS_DEVICE_FLAVOUR=f))
    info = {"ref": ref, "built": time.strftime("%Y-%m-%d %H:%M:%S"), "devices": a.devices, "flavours": flv,
            "ca_pk_classical_sha256": sha(os.path.join(rig, "pki", "ca_pk_classical.bin")),
            "ca_pk_pq_sha256": sha(os.path.join(rig, "pki", "ca_pk_pq.bin")), "cc": env.get("CC"),
            "machine": os.uname().machine}
    with open(os.path.join(rig, "build.json"), "w") as f:
        json.dump(info, f, indent=1)
    log("done: %s (CA %s...)" % (rig, info["ca_pk_classical_sha256"][:16]))


if __name__ == "__main__":
    main()
