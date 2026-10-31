# Phase 0 report

**Built:** repo survey (`REPO_MAP.md`); frozen archive `docs/risk_v1_archive/` (RISK_SYSTEM.md, docs/risk/, risk_engine/, README, `MANIFEST.sha256` with 99 entries covering archive + live originals, read-only); tracker (`STATE/REQUIREMENTS/STATUS/DECISIONS`); scripts in `tools/risk_v2/`; v2 skeleton (`risk_v2/` Makefile, empty library with `rv2_version`, header stub, directories per section 3).
**Tests:** `test_placeholder_links_empty_lib` PASS. Scripts verified, incl. a negative test that `status_check.sh` fails on a Done row with a bogus test name.
**Tracker:** 89 rows; Deferred rows: IF-11, NFR-1, NFR-2, T-25..T-28 (7); FR-14 and L-1..L-10 are scope Later; everything else Not started.
**Risks:** none for v1 (checksums pass; root Makefile/CMake untouched). v2 builds with strict `-std=c11 -Werror` under macOS clang; Linux gcc not yet tried.
**Questions for owner:** see `DECISIONS.md` (language-standard deviation, RISK_SYSTEM.md path, Q-1 tag). No build-system questions blocking Phase 1.
