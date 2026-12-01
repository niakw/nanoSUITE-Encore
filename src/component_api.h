#ifndef NANOSUITE_COMPONENT_API_H
#define NANOSUITE_COMPONENT_API_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Component callbacks use a small shared result vocabulary.
 *
 * OK:
 *   the requested operation completed and its postcondition is proven.
 *
 * FAILED_CLEAN:
 *   the operation failed, but the component guarantees it left no native
 *   recovery obligation behind.
 *
 * RETRYABLE:
 *   the operation is not active yet and may be retried without tearing down
 *   already-verified protection.
 *
 * COMPROMISED:
 *   native state may have changed and ownership/restoration is not fully
 *   proven. The suite must not perform broad best-effort cleanup.
 */
typedef enum {
    SUITE_COMPONENT_OK = 0,
    SUITE_COMPONENT_RETRYABLE = 1,
    SUITE_COMPONENT_FAILED_CLEAN = -1,
    SUITE_COMPONENT_COMPROMISED = -2
} suite_component_result;

typedef struct {
    suite_component_result (*prepare)(void *ctx);
    suite_component_result (*start)(void *ctx);
    suite_component_result (*verify)(void *ctx);
    suite_component_result (*tick)(void *ctx);
    suite_component_result (*stop)(void *ctx);
    void *ctx;
} suite_component_ops;

#ifdef __cplusplus
}
#endif

#endif
