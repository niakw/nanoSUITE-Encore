CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2

BUILD_DIR := build
LIFECYCLE_TEST := $(BUILD_DIR)/test_suite_lifecycle
DNS_POLICY_TEST := $(BUILD_DIR)/test_dns_policy
DNS_WIRE_TEST := $(BUILD_DIR)/test_dns_wire
DNS_UPSTREAM_TEST := $(BUILD_DIR)/test_dns_upstream
NET_OWNER_TEST := $(BUILD_DIR)/test_suite_net_owner
DNS_CONFIG_TEST := $(BUILD_DIR)/test_dns_config
DNS_REQUEST_TEST := $(BUILD_DIR)/test_dns_request
DNS_ENGINE_TEST := $(BUILD_DIR)/test_dns_engine
SUITE_STATUS_TEST := $(BUILD_DIR)/test_suite_status
DNS_BRIDGE_TEST := $(BUILD_DIR)/test_suite_dns_bridge
DNS_SUPERVISOR_TEST := $(BUILD_DIR)/test_suite_dns_supervisor
SUITE_CONFIG_TEST := $(BUILD_DIR)/test_suite_config
LEGACY_GUARD_TEST := $(BUILD_DIR)/test_suite_legacy_guard

.PHONY: all test generate check-generated clean

all: test

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(LIFECYCLE_TEST): src/suite_lifecycle.c src/suite_lifecycle.h src/component_api.h tests/test_suite_lifecycle.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_lifecycle.c tests/test_suite_lifecycle.c

$(DNS_POLICY_TEST): src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_policy.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/dns_policy.c tests/test_dns_policy.c

$(DNS_WIRE_TEST): src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_wire.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/dns_policy.c src/dns_wire.c tests/test_dns_wire.c

$(DNS_UPSTREAM_TEST): src/dns_upstream.c src/dns_upstream.h src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_upstream.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/dns_policy.c src/dns_wire.c src/dns_upstream.c tests/test_dns_upstream.c

$(NET_OWNER_TEST): src/suite_net_owner.c src/suite_net_owner.h tests/test_suite_net_owner.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_net_owner.c tests/test_suite_net_owner.c

$(DNS_CONFIG_TEST): src/dns_config.c src/dns_config.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_config.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/dns_policy.c src/dns_config.c tests/test_dns_config.c

$(DNS_REQUEST_TEST): src/dns_request.c src/dns_request.h src/dns_config.c src/dns_config.h src/dns_upstream.c src/dns_upstream.h src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_request.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/dns_policy.c src/dns_config.c src/dns_wire.c src/dns_upstream.c src/dns_request.c tests/test_dns_request.c

$(DNS_ENGINE_TEST): src/dns_engine.c src/dns_engine.h src/dns_request.c src/dns_request.h src/dns_config.c src/dns_config.h src/dns_upstream.c src/dns_upstream.h src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_dns_engine.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DNANOSUITE_HOST_TEST -pthread -Isrc -o $@ src/dns_policy.c src/dns_config.c src/dns_wire.c src/dns_upstream.c src/dns_request.c src/dns_engine.c tests/test_dns_engine.c

$(SUITE_STATUS_TEST): src/suite_status_wire.c src/suite_status_wire.h src/suite_status_ps5.c src/suite_status_ps5.h tests/test_suite_status.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_status_wire.c src/suite_status_ps5.c tests/test_suite_status.c

$(DNS_BRIDGE_TEST): src/suite_dns_bridge.c src/suite_dns_bridge.h src/dns_engine.c src/dns_engine.h src/dns_request.c src/dns_request.h src/dns_config.c src/dns_config.h src/dns_upstream.c src/dns_upstream.h src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_suite_dns_bridge.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DNANOSUITE_HOST_TEST -pthread -Isrc -o $@ src/dns_policy.c src/dns_config.c src/dns_wire.c src/dns_upstream.c src/dns_request.c src/dns_engine.c src/suite_dns_bridge.c tests/test_suite_dns_bridge.c

$(DNS_SUPERVISOR_TEST): src/suite_dns_supervisor.c src/suite_dns_supervisor.h src/suite_dns_bridge.c src/suite_dns_bridge.h src/suite_scenet_ps5.h src/dns_engine.c src/dns_engine.h src/dns_request.c src/dns_request.h src/dns_config.c src/dns_config.h src/dns_upstream.c src/dns_upstream.h src/dns_wire.c src/dns_wire.h src/dns_policy.c src/dns_policy.h src/dns_mask.h src/generated/dns_mandatory_masks.inc tests/test_suite_dns_supervisor.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DNANOSUITE_HOST_TEST -pthread -Isrc -o $@ src/dns_policy.c src/dns_config.c src/dns_wire.c src/dns_upstream.c src/dns_request.c src/dns_engine.c src/suite_dns_bridge.c src/suite_dns_supervisor.c tests/test_suite_dns_supervisor.c

$(SUITE_CONFIG_TEST): src/suite_config.c src/suite_config.h tests/test_suite_config.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_config.c tests/test_suite_config.c

$(LEGACY_GUARD_TEST): src/suite_legacy_guard.c src/suite_legacy_guard.h tests/test_suite_legacy_guard.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_legacy_guard.c tests/test_suite_legacy_guard.c

generate:
	python3 tools/generate_dns_policy.py

check-generated:
	python3 tools/generate_dns_policy.py --check

test: check-generated $(LIFECYCLE_TEST) $(DNS_POLICY_TEST) $(DNS_WIRE_TEST) $(DNS_UPSTREAM_TEST) $(NET_OWNER_TEST) $(DNS_CONFIG_TEST) $(DNS_REQUEST_TEST) $(DNS_ENGINE_TEST) $(SUITE_STATUS_TEST) $(DNS_BRIDGE_TEST) $(DNS_SUPERVISOR_TEST) $(SUITE_CONFIG_TEST) $(LEGACY_GUARD_TEST)
	./$(LIFECYCLE_TEST)
	./$(DNS_POLICY_TEST)
	./$(DNS_WIRE_TEST)
	./$(DNS_UPSTREAM_TEST)
	./$(NET_OWNER_TEST)
	./$(DNS_CONFIG_TEST)
	./$(DNS_REQUEST_TEST)
	./$(DNS_ENGINE_TEST)
	./$(SUITE_STATUS_TEST)
	./$(DNS_BRIDGE_TEST)
	./$(DNS_SUPERVISOR_TEST)
	./$(SUITE_CONFIG_TEST)
	./$(LEGACY_GUARD_TEST)
	python3 tools/check_components.py COMPONENTS.lock

clean:
	rm -rf $(BUILD_DIR)
