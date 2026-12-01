#ifndef NANOSUITE_FIREWALL_ENGINE_H
#define NANOSUITE_FIREWALL_ENGINE_H

#include "component_api.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct suite_firewall_engine suite_firewall_engine;

suite_component_ops suite_firewall_engine_component_ops(
    suite_firewall_engine *engine);

#ifdef __cplusplus
}
#endif

#endif
