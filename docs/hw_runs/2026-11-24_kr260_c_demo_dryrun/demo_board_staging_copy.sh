#!/bin/bash
# The live demo on the lab hardware: 3 ESP32 (USB on this PC) -> KR260 router gateway (Wi-Fi KriaAP, raw L2) -> two AWS
# servers, with the JEV labeller. This script brings the INFRASTRUCTURE up once; the demo UI's five buttons then only send
# commands to the ESP32s' serial consoles (demo-ui/config/scenarios/board.json). Nothing on the screen is scripted.
#
#   scripts/demo_board.sh                  # check, start what is not running (servers, JEV, gateway), serve the UI on :8080
#   scripts/demo_board.sh --no-ui          # only the infrastructure (then: cd demo-ui && python3 -m bridge.bridge live ...)
#   scripts/demo_board.sh --ui-only        # only the UI (the gateway and servers are already up)
#   scripts/demo_board.sh --stop           # stop the demo gateway and JEV on the KR260 (the AWS servers are left running)
#   scripts/demo_board.sh --gateway-only   # restart only the gateway, forgetting the types JEV labelled (the UI's Reset)
#   options: --port N (UI)  --record NAME  --no-aes-hw  --restart-gateway
#            --sw-crypto (let the HAL's calibrated rules send small AES-GCM records and SHA-3 messages to the CPU)
#            --keep-labels (keep the types JEV labelled in an earlier run; default: a new gateway starts from the base
#            catalogue, so button 4 shows a real JEV labelling every time)
#            --jev-mock (start the mock JEV labeller on the KR260; rehearsal only)
#   env:     JEV_URL (default http://10.7.57.34:8791/v1/systemone, the real labeller). If it does not answer, JEV is down and
#            an unknown stream type is refused (the gateway asks again later). JEV_URL= (empty): the gateway's own default.
#            KR260=ubuntu@192.168.0.145  KEY=~/Downloads/server3.pem  WIFI_IF=wlx00e030939878
#
# The ESP32s must run esp32_l2spike built with sdkconfig.profile.demo (CONFIG_L2_SERIAL_TRIGGER), see that file:
#   ESP32-01 /dev/ttyUSB0 Client-Node-01 (PQ capable)   ESP32-02 /dev/ttyUSB1 Client-Node-02 (PQ capable)
#   ESP32-03 /dev/ttyACM0 Client-Node-03 (S3, Classical only)
# Do not open those ports with idf.py monitor while the UI runs: the bridge owns them (it reads the logs, writes commands).
set -u
cd "$(dirname "$0")/.."

KR260=${KR260:-ubuntu@192.168.0.145}
KEY=${KEY:-/home/group01/Downloads/server3.pem}
WIFI_IF=${WIFI_IF:-wlx00e030939878}
SRV_RECORDS_HOST=${SRV_RECORDS_HOST:-52.1.28.31}      # Server-Node-01
SRV_MONITOR_HOST=${SRV_MONITOR_HOST:-184.73.16.11}    # server-03
SRV_PORT=${SRV_PORT:-9000}
NOW=${DEMO_NOW:-2026-11-22}                           # fixed engine clock: the same rho in rehearsal and show
MOCK_PORT=18794
# the real JEV labeller (Open-Jev-9B on the lab GPU machine); JEV_URL= (empty) runs without one, --jev-mock uses the mock
JEV_URL=${JEV_URL-http://10.7.57.34:8791/v1/systemone}
RDIR=w/s3                            # the repo on the KR260 and on the servers (home-relative)
B=build/demo-board                                    # work dir on the KR260 (manifests, servers.txt, JEV work dir)

UI=1; INFRA=1; STOP=0; UIPORT=8080; RECORD=""; AESHW="--aes-hw"; RESTART=0; KEEP_LABELS=0; JEV_MOCK=${DEMO_JEV_MOCK:-0}; GWONLY=0; SWCRYPTO=${DEMO_SW_CRYPTO:-0}
while [ $# -gt 0 ]; do
    case $1 in
        --no-ui) UI=0 ;;
        --ui-only) INFRA=0 ;;
        --stop) STOP=1 ;;
        --port) UIPORT=$2; shift ;;
        --record) RECORD=$2; shift ;;
        --no-aes-hw) AESHW="" ;;
        --sw-crypto) SWCRYPTO=1 ;;
        --restart-gateway) RESTART=1 ;;
        --keep-labels) KEEP_LABELS=1 ;;
        --jev-mock) JEV_MOCK=1 ;;
        --gateway-only) GWONLY=1; RESTART=1; UI=0 ;;
        -h|--help) sed -n 2,20p "$0"; exit 0 ;;
        *) echo "unknown option $1"; exit 2 ;;
    esac
    shift
done

say() { printf '\n== [%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { echo "!! $*" >&2; exit 1; }
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=6 -o ServerAliveInterval=10)
kria() { ssh "${SSH_OPTS[@]}" "$KR260" "$@"; }
aws()  { local h=$1; shift; ssh "${SSH_OPTS[@]}" -i "$KEY" "ubuntu@$h" "$@"; }
GW_PAT="[g]ateway --router --l2 $WIFI_IF"            # [g]: pgrep must not match its own shell

if [ "$STOP" = 1 ]; then
    say "stopping the demo gateway and the mock JEV on the KR260"
    kria "sudo -n pkill -f '$GW_PAT'; pkill -f '[m]ock_jev_server.py --port $MOCK_PORT'; true"
    exit 0
fi

if [ "$INFRA" = 1 ]; then
  if [ "$GWONLY" = 1 ]; then
    # the UI's Reset: stop the old gateway FIRST (a board must not reach it while it is going away), no slow checks
    say "KR260: stopping the gateway"
    kria "sudo -n pkill -f '$GW_PAT'; for i in \$(seq 20); do pgrep -f '$GW_PAT' >/dev/null || exit 0; sleep 0.1; done"
  fi
  if [ "$GWONLY" = 0 ]; then
    say "checks: the KR260, its Wi-Fi AP, the ESP32 ports"
    kria true || die "cannot ssh to $KR260"
    kria "ip link show $WIFI_IF >/dev/null" || die "the KR260 Wi-Fi interface $WIFI_IF is missing (USB stick dropped? replug it)"
    kria "nmcli -t -f NAME connection show --active | grep -qx pq-ap" || echo "   warning: the KriaAP connection pq-ap is not active (nmcli con up pq-ap on the KR260)"
    for p in /dev/ttyUSB0 /dev/ttyUSB1 /dev/ttyACM0; do [ -e "$p" ] || echo "   warning: $p is missing (that ESP32's button will fail)"; done
    busy=$(kria "pgrep -af '[g]ateway --router' | grep -v -- '--l2 $WIFI_IF'" 2>/dev/null)
    [ -n "$busy" ] && echo "   warning: another gateway runs on the KR260 (a benchmark?): $busy"

    say "servers: Server-Node-01 on $SRV_RECORDS_HOST, server-03 on $SRV_MONITOR_HOST (port $SRV_PORT)"
    for h in "$SRV_RECORDS_HOST" "$SRV_MONITOR_HOST"; do
        if aws "$h" "pgrep -f '[s]erver $SRV_PORT --router' >/dev/null"; then
            echo "   $h: running (left as it is)"
        else
            echo "   $h: starting ./server $SRV_PORT --router --echo (log ~/server.log)"
            aws "$h" "cd ~/$RDIR && test -x server && (setsid nohup stdbuf -oL ./server $SRV_PORT --router --echo </dev/null >~/server.log 2>&1 &) ; sleep 1; pgrep -f '[s]erver $SRV_PORT --router' >/dev/null" \
                || die "$h: the server did not start (see ~/server.log there)"
        fi
    done

    say "KR260: manifests (signed, one per device certificate name) and the server list"
    kria "cd ~/$RDIR && mkdir -p $B/manifests $B/jev && \
        sh scripts/rv2_test_manifest.sh $B/manifests Client-Node-01 bedside-monitor '\"device-heartbeat\", \"battery-sensor-diagnostics\", \"ecg-waveform-stream\"' && \
        sh scripts/rv2_test_manifest.sh $B/manifests Client-Node-02 pulse-oximeter  '\"device-heartbeat\"' && \
        sh scripts/rv2_test_manifest.sh $B/manifests Client-Node-03 wearable-cgm    '\"device-heartbeat\", \"cgm-glucose-stream\"' && \
        printf 'Server-Node-01 $SRV_RECORDS_HOST:$SRV_PORT\nserver-03 $SRV_MONITOR_HOST:$SRV_PORT\n' > $B/servers.txt" \
        || die "manifests failed on the KR260 (is rv2_manifest_tool built there? make rv2_manifest_tool)"
  fi

    if [ "$GWONLY" = 1 ]; then              # keep the JEV choice, skip its health checks
        if [ "$JEV_MOCK" = 1 ]; then JEV_SET="JEV_URL=http://127.0.0.1:$MOCK_PORT/v1/systemone"; else JEV_SET=${JEV_URL:+JEV_URL=$JEV_URL}; fi
    elif [ -n "${JEV_URL:-}" ] && [ "$JEV_MOCK" = 0 ]; then
        say "JEV: the real labeller at $JEV_URL"
        kria "curl -s -m 5 -o /dev/null ${JEV_URL%/v1/*}/health" || echo "   warning: $JEV_URL does not answer from the KR260 (unknown stream types will be refused)"
        JEV_SET="JEV_URL=$JEV_URL"
        kria "pkill -f '[m]ock_jev_server.py'; true"
    elif [ "$JEV_MOCK" = 1 ]; then
        say "JEV: the MOCK labeller on the KR260 (port $MOCK_PORT; rehearsal only)"
        # each check in its own ssh call: a pgrep in the same remote shell would match that shell's own command line
        if ! kria "pgrep -f '[m]ock_jev_server.py --port $MOCK_PORT' >/dev/null"; then
            kria "cd ~/$RDIR || exit 1; setsid nohup python3 tools/risk_v2/jev/mock_jev_server.py --port $MOCK_PORT </dev/null >/tmp/jev-mock.log 2>&1 &"
            sleep 1
        fi
        kria "curl -s -m 3 -o /dev/null http://127.0.0.1:$MOCK_PORT/" || die "the mock JEV does not answer on :$MOCK_PORT (/tmp/jev-mock.log on the KR260)"
        JEV_SET="JEV_URL=http://127.0.0.1:$MOCK_PORT/v1/systemone"
    else
        say "JEV: no JEV_URL set: the gateway asks the default http://127.0.0.1:8791 on the KR260"
        kria "pkill -f '[m]ock_jev_server.py'; true"
        if kria "curl -s -m 3 -o /dev/null http://127.0.0.1:8791/"; then echo "   a JEV answers there"; else echo "   nothing answers: JEV is DOWN, unknown stream types will be refused (set JEV_URL for the real labeller)"; fi
        JEV_SET=""
    fi

    if [ "$RESTART" = 1 ]; then kria "sudo -n pkill -f '$GW_PAT'; sleep 1"; fi
    if kria "pgrep -f '$GW_PAT' >/dev/null"; then
        say "KR260: the demo gateway is already running (log /tmp/gw-demo.log; --restart-gateway to restart it)"
    else
        # The loaded bitstream decides the board preset: the combined AES+Keccak design needs kr260_combined, or the HAL
        # refuses the hardware (wrong addresses) and everything runs in software.
        PERS=$(kria "cat /run/pq_fpga_personality 2>/dev/null")
        case $PERS in *combined*) BOARD=kr260_combined ;; *) BOARD=${PQ_BOARD:-kr260} ;; esac
        if [ "$KEEP_LABELS" = 0 ]; then    # types JEV labelled before are kept in registry-N.json: start without them
            kria "cd ~/$RDIR && sudo -n rm -rf $B/jev/registry-*.json $B/jev/label-*.log $B/jev/cache"
        fi
        say "KR260: starting the router gateway on $WIFI_IF (FPGA: ${PERS:-none}, PQ_BOARD=$BOARD; log /tmp/gw-demo.log)"
        # setsid BEFORE sudo: the gateway must not stay attached to this ssh session (ssh would never return)
        # Every crypto call on the FPGA (the demo shows the hardware). The calibrated defaults of kr260_combined send AES-GCM
        # records under 1360 B and SHA-3 messages under 256 B to the CPU (it is faster there), i.e. every demo record and most
        # ML-KEM hashing. PQ_HW_QUEUE=0: no size rule, an idle engine is always used (a busy one still means software);
        # KECCAK_MIN_HW_BYTES=0: SHA-3 of any size on the FPGA; KECCAK_SQUEEZE_LANES=127: one FPGA run returns the most
        # output it can, so long SHAKE squeezes (ML-KEM matrix) continue in software less often. --sw-crypto: the defaults.
        HWENV="PQ_HW_QUEUE=0 KECCAK_MIN_HW_BYTES=0 KECCAK_SQUEEZE_LANES=127"
        [ "$SWCRYPTO" = 1 ] && HWENV=""
        kria "cd ~/$RDIR || exit 1; setsid sudo -n env PQ_BOARD=$BOARD $HWENV PQ_PKI_DIR=pki PQ_STATS=1 PQ_LOG_BRIEF=1 $JEV_SET PYTHONDONTWRITEBYTECODE=1 \
            stdbuf -oL -eL ./gateway --router --l2 $WIFI_IF --servers $B/servers.txt \
            --manifest-dir $B/manifests --manifest-issuer-pk $B/manifests/issuer.pk \
            --jev-script tools/risk_v2/jev/enroll_type.py --jev-python python3 --jev-retry 2 --jev-work $B/jev \
            --now $NOW $AESHW --idle-init 60 --idle-min 10 --idle-max 300 --keepalive 10 </dev/null >/tmp/gw-demo.log 2>&1 &
            for i in \$(seq 50); do grep -q 'listening for devices' /tmp/gw-demo.log 2>/dev/null && exit 0; sleep 0.2; done; tail -20 /tmp/gw-demo.log; exit 1" \
            || die "the gateway did not start (above: the end of /tmp/gw-demo.log on the KR260)"
        kria "grep -E 'link|server' /tmp/gw-demo.log | head -6"
    fi
fi

if [ "$UI" = 1 ]; then
    say "demo UI: http://localhost:$UIPORT   (each button only sends commands to an ESP32; Reset closes every device session)"
    # the UI's Reset runs "scripts/demo_board.sh --gateway-only" (board.json gateway.restart): it inherits the JEV choice
    export JEV_URL DEMO_JEV_MOCK=$JEV_MOCK DEMO_SW_CRYPTO=$SWCRYPTO
    cd demo-ui && exec python3 -m bridge.bridge live --scenario board --target board --topology config/topology.board.json --reset-gateway \
        --port "$UIPORT" ${RECORD:+--record "$RECORD"}
fi
