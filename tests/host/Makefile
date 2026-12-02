ROOT   := ../..
CORE   := $(ROOT)/firmware/components/pocketcore
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -I$(CORE)/include
LDLIBS := -lm
SRCS   := test_core.c $(wildcard $(CORE)/src/*.c)
FIX    := fixtures
IMAGE  := build/sample.bin
VECTORS := build/mlfeat_vectors.txt

.PHONY: test clean
test: test_core $(IMAGE) $(VECTORS)
	./test_core $(IMAGE) $(VECTORS) $(ROOT)/firmware/model/model.bin

test_core: $(SRCS) $(wildcard $(CORE)/include/*.h)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

# Build a tiny image with the real Python builder so the C test can check
# both sides agree on hashing, parsing and pruning.
$(IMAGE): $(wildcard $(FIX)/*.txt) $(ROOT)/tools/build_blocklist.py
	python3 $(ROOT)/tools/build_blocklist.py --out $@ \
		--source $(FIX)/sample_hosts.txt --source $(FIX)/sample_domains.txt \
		--source $(FIX)/sample_adblock.txt --allow $(FIX)/sample_allow.txt

# Feature vectors from the training code, checked against mlfeat.c.
$(VECTORS): $(ROOT)/tools/ml/features.py
	@mkdir -p build
	python3 $(ROOT)/tools/ml/features.py --vectors $@

clean:
	rm -rf test_core test_core.dSYM build
