#ifndef RISK_DECISION_H
#define RISK_DECISION_H

/*
 * risk_decision.h — Decision engine: ERS → CryptoMode + rekey flag.
 *
 * compute_decision is pure. It does NOT modify session state.
 */

#include "risk_ers.h"

/*
 * compute_decision — map an ERSResult to a RiskDecision.
 *
 * session_id:  string key placed in the returned decision for the caller
 * ers_result:  output of compute_ers for this scoring cycle
 * session:     current session context (read-only: re_last_crs_score for rekey
 *              delta; may be NULL, treated as last_score = 0)
 * config:      gateway config supplying thresholds and available_modes
 *
 * IMPORTANT: this function does NOT write to session. The scoring loop is
 * responsible for updating re_last_crs_score, re_recommended_mode, etc.
 * after calling this function. This keeps the function pure and testable.
 */
RiskDecision compute_decision(const char          *session_id,
                               const ERSResult    *ers_result,
                               const session_ctx_t *session,
                               const GatewayConfig *config);

#endif /* RISK_DECISION_H */
