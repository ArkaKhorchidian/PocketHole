# Runs the firmware's DNS proxy (UDP + TCP, plain + emulated DNS-over-TLS) on
# the host against a fake resolver. See run.py.
ROOT   := ../..
MAIN   := $(ROOT)/firmware/main
CORE   := $(ROOT)/firmware/components/pocketcore
PORTS  := -DDNS_PORT=15353 -DUPSTREAM_PORT=15354
CFLAGS := -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
          -g -fsanitize=address,undefined $(PORTS) -Istubs -I$(MAIN) -I$(CORE)/include
SRCS   := harness.c $(MAIN)/dns_proxy.c $(CORE)/src/dns_msg.c $(CORE)/src/hashset.c \
          $(CORE)/src/bloom.c $(CORE)/src/devstats.c $(CORE)/src/dotframe.c

.PHONY: test clean
test: build/harness
	python3 run.py build/harness

build/harness: $(SRCS) $(wildcard stubs/*.h stubs/*/*.h) $(MAIN)/dns_proxy.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(SRCS) -lpthread

clean:
	rm -rf build
