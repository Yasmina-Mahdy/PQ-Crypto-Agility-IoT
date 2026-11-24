# Step 0: merge prep and rebuild (2026-11-24)
PR #31 (armv7 build fixes) and PR #33 (AES DMA copy mode) merged into staging with normal merge commits (378d36b, 2ea1b72). No CI is configured on the repo (0 status checks);
tools/run_all_checks.sh was 70/70 on both PR branches before the merge. Staging = **2ea1b7217884e8f30816f4aa6824da1ab5e61aa7**.
Deployed to the board with `git archive` of that commit (tarball sha256 5d915e74e3f5...), old tree kept as ~/pq.prev; rebuilt with y0_build.sh (PQ_OPENSSL_PREFIX / PQ_LIBOQS_PREFIX = ~/pq-deps/armv7, make vars in mkvars.sh). Build 17:50:54 -> 17:56:55 UTC, exit 0.
Start-up line of the new gateway: see gateway_startup.log (verified=yes, liboqs options). env.txt = board state.
