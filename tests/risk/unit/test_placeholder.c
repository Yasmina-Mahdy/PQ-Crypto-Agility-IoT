/*
 * test_placeholder.c - checks that the one public header compiles on its own and the library links.
 */
#include <stdio.h>
#include <string.h>
#include "risk.h"   /* the one public header must be self-sufficient */

int main(void) {
    int ok = rv2_version() && strncmp(rv2_version(), "risk", 4) == 0;
    printf("%s test_placeholder_links_empty_lib\n", ok ? "PASS" : "FAIL");
    rv2_engine_cfg cfg; rv2_wear w; rv2_open_result r; rv2_session_req q; rv2_event e; rv2_wear_report wr;
    (void)cfg; (void)w; (void)r; (void)q; (void)e; (void)wr;   /* compiling is the check */
    int api = RV2_HOP_UPSTREAM == 1 && RV2_WEAR_AT_LIMIT == 3;
    printf("%s API-1_public_header_alone_exposes_all_types\n", api ? "PASS" : "FAIL");
    return ok && api ? 0 : 1;
}
