CC ?= cc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2

BUILD_DIR := build
TEST_BIN := $(BUILD_DIR)/test_suite_lifecycle

.PHONY: all test clean

all: test

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TEST_BIN): src/suite_lifecycle.c src/suite_lifecycle.h src/component_api.h tests/test_suite_lifecycle.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Isrc -o $@ src/suite_lifecycle.c tests/test_suite_lifecycle.c

test: $(TEST_BIN)
	./$(TEST_BIN)
	python3 tools/check_components.py COMPONENTS.lock

clean:
	rm -rf $(BUILD_DIR)
