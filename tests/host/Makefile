ROOT    := ../..
CORE    := $(ROOT)/firmware/components/pocketcore
# Same mbedTLS (3.6) the firmware uses, built for the host from ESP-IDF.
IDF_PATH ?= $(HOME)/esp/esp-idf-v5.5.6
MBEDTLS := $(IDF_PATH)/components/mbedtls/mbedtls
MBEDLIB := build/mbedtls/library/libmbedcrypto.a
CFLAGS  := -std=c11 -Wall -Wextra -Werror -g -fsanitize=address,undefined \
           -I$(CORE)/include -I$(MBEDTLS)/include
LDLIBS  := $(MBEDLIB) -lm
SRCS    := test_core.c $(wildcard $(CORE)/src/*.c)
FIX     := fixtures
IMAGE   := build/sample.bin
VECTORS := build/mlfeat_vectors.txt
# Python with `cryptography` (tools/publish/requirements.txt) for the signed
# manifest round trip.
PY      ?= $(ROOT)/tools/ml/.venv/bin/python
SIGNED  := build/update/manifest.txt

.PHONY: test clean
test: test_core $(IMAGE) $(VECTORS) $(SIGNED)
	./test_core $(IMAGE) $(VECTORS) $(ROOT)/firmware/model/model.bin build/update

test_core: $(SRCS) $(wildcard $(CORE)/include/*.h) $(MBEDLIB)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

$(MBEDLIB):
	cmake -S $(MBEDTLS) -B build/mbedtls -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
		-DCMAKE_BUILD_TYPE=Release -DUSE_SHARED_MBEDTLS_LIBRARY=OFF > build/mbedtls-cmake.log
	cmake --build build/mbedtls --target mbedcrypto -j8 > build/mbedtls-build.log

# Build a tiny image with the real Python builder so the C test can check
# both sides agree on hashing, parsing and pruning.
$(IMAGE): $(wildcard $(FIX)/*.txt) $(ROOT)/tools/build_blocklist.py Makefile
	python3 $(ROOT)/tools/build_blocklist.py --out $@ --serial 2026120201 \
		--source $(FIX)/sample_hosts.txt --source $(FIX)/sample_domains.txt \
		--source $(FIX)/sample_adblock.txt --allow $(FIX)/sample_allow.txt

# Feature vectors from the training code, checked against mlfeat.c.
$(VECTORS): $(ROOT)/tools/ml/features.py
	@mkdir -p build
	python3 $(ROOT)/tools/ml/features.py --vectors $@

# A manifest signed by the real publishing script with a throwaway key; the
# C side must accept it and reject a tampered copy.
$(SIGNED): $(ROOT)/tools/publish/make_manifest.py $(ROOT)/tools/publish/keygen.py $(IMAGE) Makefile
	@mkdir -p build/update
	$(PY) $(ROOT)/tools/publish/keygen.py --force --priv build/update/test_key.pem \
		--pub build/update/test_pub.pem > /dev/null
	$(PY) $(ROOT)/tools/publish/make_manifest.py --key build/update/test_key.pem \
		--base-url https://example.invalid/updates --out build/update --seq 7 \
		--blocklist $(IMAGE) --model $(ROOT)/firmware/model/model.bin > /dev/null

clean:
	rm -rf test_core test_core.dSYM build
