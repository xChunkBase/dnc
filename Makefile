CC      ?= cc
AR      ?= ar
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
CFLAGS  += -Iinclude -Isrc -Ivendor
SANFLAGS = -std=c11 -g -O1 -Wall -Wextra -Werror -Wpedantic -Wshadow -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Isrc -Ivendor

ifeq ($(OS),Windows_NT)
EXE      = .exe
LDFLAGS ?= -static-libgcc -lws2_32 -lbcrypt
else
EXE      =
LDFLAGS ?= -pthread
endif

BUILD_DIR = build

VENDOR_SRCS = vendor/monocypher.c
CORE_SRCS   = src/core/dnc_slab.c \
              src/core/dnc_wheel.c \
              src/core/dnc_crypto.c \
              src/core/dnc_dns.c \
              src/core/dnc_frames.c \
              src/core/dnc_rlnc.c \
              src/core/dnc_cc.c \
              src/core/dnc_swarm.c \
              src/core/dnc_stream.c \
              src/core/dnc_session.c

IO_SRCS     = src/io/dnc_os.c \
              src/io/dnc_hunter.c \
              src/io/dnc_proxy.c

VENDOR_OBJS = $(patsubst %.c,$(BUILD_DIR)/%.o,$(VENDOR_SRCS))
CORE_OBJS   = $(patsubst %.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))
IO_OBJS     = $(patsubst %.c,$(BUILD_DIR)/%.o,$(IO_SRCS))

UNIT_TESTS  = $(BUILD_DIR)/test_core$(EXE)
SIM_BIN     = $(BUILD_DIR)/dnc_sim$(EXE)
BENCH_BIN   = $(BUILD_DIR)/bench_codec$(EXE)
CHAOS_BIN   = $(BUILD_DIR)/dns_chaos_proxy$(EXE)
SERVER_BIN  = $(BUILD_DIR)/dnc-server$(EXE)
CLIENT_BIN  = $(BUILD_DIR)/dnc-client$(EXE)

.PHONY: all lib bins chaos test test-san sim sim-san bench clean

all: lib bins

lib: $(BUILD_DIR)/libdnc_core.a

bins: $(SERVER_BIN) $(CLIENT_BIN)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)/vendor $(BUILD_DIR)/src/core $(BUILD_DIR)/src/io $(BUILD_DIR)/src/bin $(BUILD_DIR)/tests/unit $(BUILD_DIR)/tests/sim $(BUILD_DIR)/tests/bench

$(BUILD_DIR)/vendor/%.o: vendor/%.c | $(BUILD_DIR)
	$(CC) -std=c11 -O3 -Wall -Ivendor -c $< -o $@

$(BUILD_DIR)/src/core/%.o: src/core/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/src/io/%.o: src/io/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/libdnc_core.a: $(VENDOR_OBJS) $(CORE_OBJS) $(IO_OBJS)
	$(AR) rcs $@ $^

$(SERVER_BIN): src/bin/dnc_server_main.c $(BUILD_DIR)/libdnc_core.a
	$(CC) $(CFLAGS) $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

$(CLIENT_BIN): src/bin/dnc_client_main.c $(BUILD_DIR)/libdnc_core.a
	$(CC) $(CFLAGS) $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

$(UNIT_TESTS): tests/unit/test_core.c $(BUILD_DIR)/libdnc_core.a
	$(CC) $(CFLAGS) $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

$(SIM_BIN): tests/sim/dnc_sim.c $(BUILD_DIR)/libdnc_core.a
	$(CC) -std=c11 -O3 -Wall -Wextra -Werror -Iinclude -Isrc -Ivendor $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

test: $(UNIT_TESTS)
	./$(UNIT_TESTS)

test-san: | $(BUILD_DIR)
	$(CC) $(SANFLAGS) tests/unit/test_core.c $(CORE_SRCS) $(IO_SRCS) $(VENDOR_SRCS) $(LDFLAGS) -o $(BUILD_DIR)/test_core_san
	./$(BUILD_DIR)/test_core_san

sim: $(SIM_BIN)
	./$(SIM_BIN)

sim-san: | $(BUILD_DIR)
	$(CC) $(SANFLAGS) tests/sim/dnc_sim.c $(CORE_SRCS) $(IO_SRCS) $(VENDOR_SRCS) $(LDFLAGS) -o $(BUILD_DIR)/dnc_sim_san
	./$(BUILD_DIR)/dnc_sim_san

$(CHAOS_BIN): tests/bench/dns_chaos_proxy.c $(BUILD_DIR)/libdnc_core.a
	$(CC) $(CFLAGS) $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

chaos: $(CHAOS_BIN)

$(BENCH_BIN): tests/bench/bench_codec.c $(BUILD_DIR)/libdnc_core.a
	$(CC) -std=c11 -O3 -Wall -Wextra -Werror -Iinclude -Isrc -Ivendor $< $(BUILD_DIR)/libdnc_core.a $(LDFLAGS) -o $@

bench: $(BENCH_BIN)
	./$(BENCH_BIN)

clean:
	rm -rf $(BUILD_DIR)
