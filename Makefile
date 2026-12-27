CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -pthread
LDFLAGS ?= -pthread

SRCS := src/tls_craft.c src/alfredsni.c src/dns_cache.c src/proxy.c
BIN := alfredsni
TEST_BIN := test_suite

.PHONY: all test clean install

all: $(BIN)

$(BIN): $(SRCS) src/main.c
	$(CC) $(CFLAGS) -fPIE $(SRCS) src/main.c -o $(BIN) $(LDFLAGS) -pie

$(TEST_BIN): $(SRCS) tests/test_suite.c
	$(CC) $(CFLAGS) $(SRCS) tests/test_suite.c -o $(TEST_BIN) $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -f $(BIN) $(TEST_BIN)
