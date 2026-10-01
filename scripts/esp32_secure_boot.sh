#!/usr/bin/env bash
# Secure Boot helper for the ESP32 client (Stage 1: signed apps, no eFuse burned).
#
#   esp32_secure_boot.sh keygen              create the signing key (outside the repo, mode 0600)
#   esp32_secure_boot.sh check-chip PORT     read-only: chip revision and eFuse state of a board
#   esp32_secure_boot.sh build               build the SIGNED firmware into esp32/build-secure/
#   esp32_secure_boot.sh verify              check the built image's signature with espsecure
#   esp32_secure_boot.sh qemu-test           signature checks on good / tampered / unsigned / wrong-key
#                                            images (V1 also boots them in QEMU; a V2 image needs a real board)
#   esp32_secure_boot.sh flash PORT          flash the signed build to a board
#   esp32_secure_boot.sh verify-board PORT   read the app back from the board and check its signature
#   esp32_secure_boot.sh refusal-test PORT   SB_VERSION=1 only: on the real board, check the bootloader
#                                            refuses tampered / unsigned / wrong-key apps (no eFuse burned)
#
# SB_VERSION=2 (default) is Secure Boot V2, RSA-3072: needs a classic ESP32 of revision v3.0 or later.
# SB_VERSION=1 is the legacy V1, ECDSA-P256, for v1.x chips (separate key, build dir and overlay).
#
# Nothing here burns an eFuse. The normal build (esp32/build/) is never touched.
# Signing key: $PQ_IOT_KEY_DIR/secure_boot_v2_signing_key.pem (V1: secure_boot_signing_key.pem),
# default dir ~/.pq-iot/. Keep it out of git and back it up: it is the only key that can ever sign
# firmware for a board that later has Secure Boot enabled in hardware.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ESP="$ROOT/esp32"
SB_VERSION="${SB_VERSION:-2}"
case "$SB_VERSION" in
    2) BUILD_NAME=build-secure;    OVERLAY=sdkconfig.secureboot-stage1;    KEY_FILE=secure_boot_v2_signing_key.pem
       KEY_SCHEME=rsa3072;  KEY_DESC="RSA-3072" ;;
    1) BUILD_NAME=build-secure-v1; OVERLAY=sdkconfig.secureboot-stage1-v1; KEY_FILE=secure_boot_signing_key.pem
       KEY_SCHEME=ecdsa256; KEY_DESC="ECDSA-P256" ;;
    *) echo "error: SB_VERSION must be 1 or 2" >&2; exit 2 ;;
esac
BUILD="$ESP/$BUILD_NAME"
KEY_DIR="${PQ_IOT_KEY_DIR:-$HOME/.pq-iot}"
KEY="$KEY_DIR/$KEY_FILE"
IDF_ACTIVATE="${IDF_ACTIVATE:-$HOME/.espressif/tools/activate_idf_v6.1.sh}"

die() { echo "error: $*" >&2; exit 1; }

# The IDF environment: use it if already active. Otherwise re-run this script inside a shell that
# has sourced the activate script (that script must be sourced by a plain `bash -c`, not from here).
ORIG_ARGS=("$@")
need_idf() {
    if [ -z "${IDF_PATH:-}" ] || ! command -v espsecure >/dev/null 2>&1; then
        [ -f "$IDF_ACTIVATE" ] || die "ESP-IDF not active and $IDF_ACTIVATE not found (set IDF_ACTIVATE)"
        [ -z "${PQ_IDF_REEXEC:-}" ] || die "ESP-IDF environment could not be activated from $IDF_ACTIVATE"
        PQ_IDF_REEXEC=1 exec bash -c '. "$1" >/dev/null 2>&1; shift; exec "$@"' bash "$IDF_ACTIVATE" "$0" ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}
    fi
}

idf() { python "$IDF_PATH/tools/idf.py" "$@"; }

need_key() { [ -f "$KEY" ] || die "no signing key at $KEY — run: $0 keygen"; }

cmd_keygen() {
    need_idf
    [ ! -e "$KEY" ] || die "$KEY already exists — not overwriting (delete it yourself if you really mean to)"
    mkdir -p "$KEY_DIR"
    chmod 700 "$KEY_DIR"
    ( umask 077; espsecure generate-signing-key --version "$SB_VERSION" --scheme "$KEY_SCHEME" "$KEY" >/dev/null 2>&1 ) \
        || die "espsecure could not generate the key"
    chmod 600 "$KEY"
    echo "created $KEY (Secure Boot V$SB_VERSION, $KEY_DESC, mode 0600)"
    echo
    echo "BACK THIS FILE UP NOW (offline, e.g. an encrypted USB stick). Never commit it."
    echo "If you later burn Secure Boot into a board and lose this key, that board can never be"
    echo "updated again; a leaked key lets anyone sign firmware for it."
}

cmd_check_chip() {
    local port="${1:-}"
    [ -n "$port" ] || die "usage: $0 check-chip PORT   (e.g. /dev/ttyUSB0)"
    need_idf
    echo "== chip =="
    local info; info="$(esptool --port "$port" chip-id 2>&1 || true)"
    echo "$info" | grep -E 'Chip type|Chip is|Features|MAC|Chip ID' || true
    echo
    echo "== eFuse state (read-only) =="
    espefuse --port "$port" summary 2>&1 \
        | grep -E 'CODING_SCHEME|ABS_DONE|FLASH_CRYPT_CNT|JTAG_DISABLE|UART_DOWNLOAD_DIS|DISABLE_DL|RD_DIS|BLK1|BLK2' || true
    echo
    local major; major="$(echo "$info" | sed -n 's/.*revision v\([0-9]*\)\..*/\1/p' | head -1)"
    echo "Expect ABS_DONE_0 / ABS_DONE_1 = False (Secure Boot not enabled) and FLASH_CRYPT_CNT = 0 on a fresh board."
    if [ "$SB_VERSION" = 2 ] && [ -n "$major" ] && [ "$major" -lt 3 ]; then
        echo "WARNING: chip revision v$major.x — Secure Boot V2 needs v3.0 or later. Use SB_VERSION=1 for this chip."
    elif [ "$SB_VERSION" = 1 ] && [ -n "$major" ] && [ "$major" -ge 3 ]; then
        echo "NOTE: chip revision v$major.x supports Secure Boot V2 (recommended); V1 is the legacy scheme."
    fi
}

cmd_build() {
    need_idf
    need_key
    mkdir -p "$BUILD"
    # the signing key path goes in a generated file so no home directory is committed
    printf 'CONFIG_SECURE_BOOT_SIGNING_KEY="%s"\n' "$KEY" > "$BUILD/sdkconfig.key"
    # the build dir's sdkconfig is derived state: regenerate it so edits to the overlay always apply
    rm -f "$BUILD/sdkconfig"
    ( cd "$ESP" && IDF_TARGET=esp32 idf -B "$BUILD_NAME" \
          -DSDKCONFIG="$BUILD/sdkconfig" \
          -DSDKCONFIG_DEFAULTS="$ESP/sdkconfig.defaults;$ESP/$OVERLAY;$BUILD/sdkconfig.key" \
          build )
    echo
    echo "signed build (Secure Boot V$SB_VERSION): $BUILD/pq_iot_client.bin"
}

app_bin() { echo "$BUILD/pq_iot_client.bin"; }
unsigned_bin() { echo "$BUILD/pq_iot_client-unsigned.bin"; }

# Signature check of one image under our key; prints nothing, returns espsecure's verdict.
sig_ok() { espsecure verify-signature --version "$SB_VERSION" --keyfile "$KEY" "$1" >/dev/null 2>&1; }

cmd_verify() {
    need_idf
    need_key
    local bin; bin="$(app_bin)"
    [ -f "$bin" ] || die "$bin not found — run: $0 build"
    espsecure verify-signature --version "$SB_VERSION" --keyfile "$KEY" "$bin" 2>&1 | grep -v DEPRECATED
    echo "signature check on $(basename "$bin") (Secure Boot V$SB_VERSION): OK"
}

cmd_flash() {
    local port="${1:-}"
    [ -n "$port" ] || die "usage: $0 flash PORT"
    need_idf
    [ -f "$(app_bin)" ] || die "no signed build — run: $0 build"
    ( cd "$ESP" && IDF_TARGET=esp32 idf -B "$BUILD_NAME" -DSDKCONFIG="$BUILD/sdkconfig" -p "$port" flash )
}

# ── tests ────────────────────────────────────────────────────────────────

QEMU_PID=""
work=""
qemu_stop() { [ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null && wait "$QEMU_PID" 2>/dev/null || true; QEMU_PID=""; }

qemu_bin() {
    local q
    q="$(command -v qemu-system-xtensa || true)"
    [ -n "$q" ] || q="$(ls "$HOME"/.espressif/tools/tools/qemu-xtensa/*/qemu/bin/qemu-system-xtensa 2>/dev/null | head -1)"
    [ -n "$q" ] || die "qemu-system-xtensa not found — python \$IDF_PATH/tools/idf_tools.py install qemu-xtensa"
    echo "$q"
}

# Runs a flash image in QEMU with the console written to a file, for N seconds.
qemu_log_run() {   # image log seconds
    local q; q="$(qemu_bin)"
    "$q" -nographic -machine esp32 -m 4M -drive "file=$1,if=mtd,format=raw" \
         -serial "file:$2" -monitor none >/dev/null 2>&1 &
    QEMU_PID=$!
    sleep "$3"
    qemu_stop
}

# Overwrites the app region of a flash image: put_app IMAGE OFFSET NEWAPP SIGNEDAPP (padded with erased 0xFF).
put_app() {
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys
img, off, app, signed = sys.argv[1], int(sys.argv[2], 0), sys.argv[3], sys.argv[4]
d = bytearray(open(img, "rb").read())
new = open(app, "rb").read()
old = len(open(signed, "rb").read())
d[off:off + old] = new + b"\xff" * max(0, old - len(new))
open(img, "wb").write(d)
PY
}

flip_byte() {   # FILE OFFSET
    python3 - "$1" "$2" <<'PY'
import sys
p, off = sys.argv[1], int(sys.argv[2], 0)
d = bytearray(open(p, "rb").read())
d[off] ^= 0xFF
open(p, "wb").write(d)
PY
}

cmd_qemu_test() {
    need_idf
    need_key
    [ -f "$(app_bin)" ] || die "no signed build — run: $0 build"
    [ -f "$(unsigned_bin)" ] || die "$(unsigned_bin) not found — rebuild with: $0 build"
    work="$(mktemp -d)"          # global: the EXIT trap runs after this function has returned
    trap 'qemu_stop; rm -rf "$work"' EXIT
    local fail=0 signed unsigned; signed="$(app_bin)"; unsigned="$(unsigned_bin)"

    # the app offset comes from the build's own flash_args ("0x20000 pq_iot_client.bin")
    local app_off; app_off="$(awk '$2=="pq_iot_client.bin"{print $1}' "$BUILD/flash_args")"
    [ -n "$app_off" ] || die "could not read the app offset from $BUILD/flash_args"

    # ── A. signature checks with espsecure (what a bootloader / OTA check would compute) ──
    echo "== A. signature checks (Secure Boot V$SB_VERSION, $KEY_DESC) =="
    check() {   # expected(ok|bad) description file
        local got=bad; sig_ok "$3" && got=ok
        if [ "$got" = "$1" ]; then echo "   PASS: $2 -> $([ "$1" = ok ] && echo accepted || echo rejected)"
        else echo "   FAIL: $2 -> $([ "$got" = ok ] && echo accepted || echo rejected), expected $([ "$1" = ok ] && echo accepted || echo rejected)"; fail=1; fi
    }
    check ok  "signed image, our key" "$signed"

    cp "$signed" "$work/tampered_app.bin"
    flip_byte "$work/tampered_app.bin" 0x2000
    check bad "signed image with one byte flipped" "$work/tampered_app.bin"

    check bad "unsigned image" "$unsigned"

    espsecure generate-signing-key --version "$SB_VERSION" --scheme "$KEY_SCHEME" "$work/attacker.pem" >/dev/null 2>&1
    espsecure sign-data --version "$SB_VERSION" --keyfile "$work/attacker.pem" --output "$work/app_attacker.bin" "$unsigned" >/dev/null 2>&1 \
        || die "could not sign the test image with the attacker key"
    check bad "image signed by a different key" "$work/app_attacker.bin"

    # ── B. boot the images on the emulated ESP32 ──
    if [ "$SB_VERSION" = 2 ]; then
        echo "== B. booting in QEMU: not possible for a V2 image =="
        echo "   The V2 image requires chip revision >= v3.0 and QEMU emulates v0.0, so its bootloader"
        echo "   stops at the revision check. Boot it on the real board instead: flash, then run"
        echo "   python3 scripts/esp32_client.py PORT selftest (a device with no keys yet reports FAILED: expected;"
        echo "   what matters is that it answers). The refusal of unsigned / wrong-key images"
        echo "   is done by the chip's ROM after the Secure Boot eFuses are burned (Stage 2)."
    else
        ( cd "$BUILD" && python -m esptool --chip esp32 merge-bin --output "$work/good.bin" \
              --fill-flash-size 4MB @flash_args >/dev/null 2>&1 ) || die "merge-bin failed"

        echo "== B1. signed image in QEMU: must boot and answer =="
        local q; q="$(qemu_bin)"
        "$q" -nographic -machine esp32 -m 4M -drive "file=$work/good.bin,if=mtd,format=raw" \
             -serial pty -monitor none >"$work/good.out" 2>&1 &
        QEMU_PID=$!
        local pty=""
        for _ in $(seq 1 30); do
            pty="$(grep -o '/dev/pts/[0-9]*' "$work/good.out" 2>/dev/null | head -1 || true)"
            [ -n "$pty" ] && break; sleep 0.5
        done
        [ -n "$pty" ] || die "QEMU did not open a serial pty"
        # a device with no keys yet reports "self-test: FAILED"; all that matters here is that the app runs and answers
        if python3 "$ROOT/scripts/esp32_client.py" "$pty" --boot-wait 4 selftest 2>&1 | tee "$work/good.txt" | grep -q 'self-test of device'; then
            echo "   PASS: signed app booted and its console answered"
        else
            echo "   FAIL: signed app did not come up"; tail -5 "$work/good.txt"; fail=1
        fi
        qemu_stop

        # V1 stage 1 has a bootloader that verifies the app signature at boot: check it refuses.
        cp "$work/good.bin" "$work/tampered.bin";  flip_byte "$work/tampered.bin" $((app_off + 0x2000))
        cp "$work/good.bin" "$work/unsigned.bin";  put_app "$work/unsigned.bin" "$app_off" "$unsigned" "$signed"
        cp "$work/good.bin" "$work/wrongkey.bin";  put_app "$work/wrongkey.bin" "$app_off" "$work/app_attacker.bin" "$signed"
        for kind in tampered unsigned wrongkey; do
            echo "== B2. $kind image in QEMU: must be refused by the bootloader =="
            qemu_log_run "$work/$kind.bin" "$work/$kind.log" 12
            if grep -qE 'PQ-IoT (verify-only )?client' "$work/$kind.log"; then
                echo "   FAIL: the $kind image reached the console"; fail=1
            else
                echo "   PASS: the $kind image did not boot. Bootloader said:"
                grep -E '^E \(|No bootable|signature|Secure boot' "$work/$kind.log" | head -4 | sed 's/^/     /'
            fi
        done
    fi

    [ "$fail" -eq 0 ] && echo && echo "ALL SECURE BOOT (stage 1, V$SB_VERSION) CHECKS PASSED" || { echo; echo "SOME CHECKS FAILED"; return 1; }
}

# ── tests on a real board ────────────────────────────────────────────────

app_offset() { awk '$2=="pq_iot_client.bin"{print $1}' "$BUILD/flash_args"; }

# Resets the board (RTS pulse, as esptool does) and prints what it writes to the console for N seconds,
# then pokes it with a newline: a device that booted answers with its "> " prompt.
boot_log() {   # port seconds
    PYTHONPATH="$ROOT/scripts" python3 - "$1" "$2" <<'PYEOF2'
import fcntl, struct, sys, termios, time
import esp32_client as c

def modem(fd, bit, on):
    fcntl.ioctl(fd, termios.TIOCMBIS if on else termios.TIOCMBIC, struct.pack("I", bit))

fd = c.open_port(sys.argv[1], 115200)
try:
    modem(fd, termios.TIOCM_DTR, False)        # IO0 high: boot from flash
    modem(fd, termios.TIOCM_RTS, True)         # EN low: reset
    time.sleep(0.1)
    modem(fd, termios.TIOCM_RTS, False)        # EN high: run
except OSError:
    pass                                       # not a real serial line (e.g. an emulator)
out = c.read_until(fd, lambda b: False, float(sys.argv[2]))
c.send(fd, b"\n")
out += c.read_until(fd, lambda b: False, 2)
sys.stdout.write(out.decode("utf-8", "replace"))
PYEOF2
}

cmd_verify_board() {
    local port="${1:-}"
    [ -n "$port" ] || die "usage: $0 verify-board PORT"
    need_idf
    need_key
    [ -f "$(app_bin)" ] || die "no signed build — run: $0 build"
    work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
    local off size; off="$(app_offset)"; size="$(stat -c %s "$(app_bin)")"
    echo "reading $size bytes from flash offset $off ..."
    esptool --port "$port" read-flash "$off" "$size" "$work/readback.bin" >/dev/null 2>&1 \
        || die "could not read the board's flash (port busy or no permission? try: sg dialout -c ...)"
    if cmp -s "$work/readback.bin" "$(app_bin)"; then
        echo "PASS: the app on the board is byte-for-byte the signed build"
    else
        echo "NOTE: the app on the board differs from $(app_bin) (a different build, or another key/version)"
    fi
    if sig_ok "$work/readback.bin"; then
        echo "PASS: the app on the board carries a valid Secure Boot V$SB_VERSION signature under $KEY_FILE"
    else
        echo "FAIL: the app on the board has no valid V$SB_VERSION signature under $KEY_FILE"; return 1
    fi
}

cmd_refusal_test() {
    local port="${1:-}"
    [ -n "$port" ] || die "usage: SB_VERSION=1 $0 refusal-test PORT"
    [ "$SB_VERSION" = 1 ] || die "only SB_VERSION=1 has a bootloader that checks the signature without eFuses; with V2 nothing refuses an image until Stage 2"
    need_idf
    need_key
    [ -f "$(app_bin)" ] && [ -f "$(unsigned_bin)" ] || die "no V1 signed build — run: SB_VERSION=1 $0 build"
    echo "This flashes the V1 signed build to the board on $port, then writes a tampered, an unsigned and a"
    echo "wrong-key app one at a time and watches whether the bootloader refuses each. It ends by restoring the"
    echo "good app. No eFuse is burned; everything can be undone by flashing again."
    printf "Type 'yes' to continue: "
    local a=""; read -r a || true
    [ "$a" = yes ] || die "aborted"

    work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
    local off signed unsigned fail=0; off="$(app_offset)"; signed="$(app_bin)"; unsigned="$(unsigned_bin)"

    echo "== flashing the V1 signed build =="
    ( cd "$ESP" && IDF_TARGET=esp32 idf -B "$BUILD_NAME" -DSDKCONFIG="$BUILD/sdkconfig" -p "$port" flash ) >"$work/flash.log" 2>&1 \
        || { tail -8 "$work/flash.log"; die "flashing failed"; }

    boot_ok() { grep -qE 'PQ-IoT (verify-only )?client|^> ' "$1"; }
    boot_log "$port" 8 >"$work/good.log"
    if boot_ok "$work/good.log"; then echo "   PASS: the signed app boots"
    else echo "   FAIL: the signed app did not boot"; tail -6 "$work/good.log"; fail=1; fi

    cp "$signed" "$work/tampered.bin";  flip_byte "$work/tampered.bin" 0x2000
    espsecure generate-signing-key --version 1 --scheme ecdsa256 "$work/attacker.pem" >/dev/null 2>&1
    espsecure sign-data --version 1 --keyfile "$work/attacker.pem" --output "$work/wrongkey.bin" "$unsigned" >/dev/null 2>&1 \
        || die "could not sign the wrong-key test image"
    python3 - "$unsigned" "$signed" "$work/unsigned.bin" <<'PYEOF'
import sys
new = open(sys.argv[1], "rb").read(); old = len(open(sys.argv[2], "rb").read())
open(sys.argv[3], "wb").write(new + b"\xff" * (old - len(new)))       # erased flash where the signature was
PYEOF
    for kind in tampered unsigned wrongkey; do
        echo "== $kind app: must be refused =="
        esptool --port "$port" write-flash "$off" "$work/$kind.bin" >/dev/null 2>&1 || die "could not write the $kind image"
        boot_log "$port" 10 >"$work/$kind.log"
        if boot_ok "$work/$kind.log"; then
            echo "   FAIL: the $kind app booted"; fail=1
        else
            echo "   PASS: the $kind app did not boot. Bootloader said:"
            grep -E '^E \(|No bootable|signature|Secure boot' "$work/$kind.log" | head -3 | sed 's/^/     /'
        fi
    done

    echo "== restoring the good app =="
    esptool --port "$port" write-flash "$off" "$signed" >/dev/null 2>&1 || die "could not restore the good app — run: SB_VERSION=1 $0 flash $port"
    boot_log "$port" 8 >"$work/restored.log"
    if boot_ok "$work/restored.log"; then echo "   PASS: the good app boots again"
    else echo "   FAIL: the restored app did not boot — run: SB_VERSION=1 $0 flash $port"; fail=1; fi

    [ "$fail" -eq 0 ] && { echo; echo "BOARD REFUSAL TEST PASSED"; } || { echo; echo "BOARD REFUSAL TEST FAILED"; return 1; }
}


case "${1:-}" in
    keygen)     cmd_keygen ;;
    check-chip) shift; cmd_check_chip "$@" ;;
    build)      cmd_build ;;
    verify)     cmd_verify ;;
    flash)      shift; cmd_flash "$@" ;;
    qemu-test)  cmd_qemu_test ;;
    verify-board)  shift; cmd_verify_board "$@" ;;
    refusal-test)  shift; cmd_refusal_test "$@" ;;
    *)          sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
