CC     = gcc
CFLAGS = -Wall -Wextra -std=c11 -I./include
LMATH  = -lm

# ── Source groups ────────────────────────────────────────────────────────────
SCORE_SRCS   = src/risk_scores.c
ERS_SRCS     = src/risk_ers.c    $(SCORE_SRCS) src/risk_config.c
DEC_SRCS     = src/risk_decision.c $(ERS_SRCS)

# ── Phase 2 targets (scoring math, no I/O or database) ──────────────────────

.PHONY: scores ers decisions synthetic phase2
.PHONY: test_config test_session clean

scores:
	@echo "── test_scores ──────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_scores.c $(SCORE_SRCS) $(LMATH) -o /tmp/test_scores
	/tmp/test_scores

ers:
	@echo "── test_ers ─────────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_ers.c $(ERS_SRCS) $(LMATH) -o /tmp/test_ers
	/tmp/test_ers

decisions:
	@echo "── test_decision ────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_decision.c $(DEC_SRCS) $(LMATH) -o /tmp/test_decision
	/tmp/test_decision

synthetic:
	@echo "── synthetic_runner ─────────────────────────────────"
	$(CC) $(CFLAGS) tests/synthetic_runner.c $(DEC_SRCS) $(LMATH) -o /tmp/synthetic_runner
	/tmp/synthetic_runner

phase2: scores ers decisions synthetic
	@echo ""
	@echo "══ Phase 2 complete ════════════════════════════════"

# ── Earlier targets (config + session store) ────────────────────────────────

test_config:
	@echo "── test_config ──────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_config.c src/risk_config.c $(LMATH) -o /tmp/test_config
	/tmp/test_config

test_session:
	@echo "── test_session ─────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_session.c src/risk_session.c $(LMATH) -o /tmp/test_session
	/tmp/test_session

# ── Housekeeping ─────────────────────────────────────────────────────────────

clean:
	rm -f /tmp/test_scores /tmp/test_ers /tmp/test_decision \
	      /tmp/synthetic_runner /tmp/test_config /tmp/test_session
