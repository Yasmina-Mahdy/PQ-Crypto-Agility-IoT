#ifndef RV2_JSON_H
#define RV2_JSON_H
/* Minimal strict JSON reader (internal). Duplicate keys are rejected. */
#include <stddef.h>
typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } rv2_jtype;
typedef struct rv2_jnode {
    rv2_jtype t; double num; int b; char *str;
    struct rv2_jnode **kids; char **keys; size_t n;   /* keys only for objects */
} rv2_jnode;
/* Parse JSON text into a tree. Returns NULL on error and writes the reason to err. */
rv2_jnode *rv2_json_parse(const char *s, char *err, size_t errlen);
/* Free a tree from rv2_json_parse. */
void rv2_json_free(rv2_jnode *n);
/* Look up a key in an object node. Returns NULL if absent. */
const rv2_jnode *rv2_json_get(const rv2_jnode *obj, const char *key);
#endif
