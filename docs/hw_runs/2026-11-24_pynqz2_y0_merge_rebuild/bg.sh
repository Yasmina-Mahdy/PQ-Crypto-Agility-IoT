#!/bin/bash
# bg.sh NAME CMD... : run CMD in the background (nohup), log ~/results/NAME.log, status ~/results/NAME.status (RUNNING / DONE rc / FAILED rc)
name=$1; shift; mkdir -p ~/results
echo "RUNNING $(date -u +%H:%M:%S)" > ~/results/$name.status
nohup bash -c 'rc=0; "$@" > ~/results/'$name'.log 2>&1 || rc=$?; if [ $rc -eq 0 ]; then echo "DONE 0 $(date -u +%H:%M:%S)" > ~/results/'$name'.status; else echo "FAILED $rc $(date -u +%H:%M:%S)" > ~/results/'$name'.status; fi' bash "$@" > /dev/null 2>&1 < /dev/null &
