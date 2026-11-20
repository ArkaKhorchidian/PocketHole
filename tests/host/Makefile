CORE   := ../../firmware/components/pocketcore
CFLAGS := -std=c11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -I$(CORE)/include
SRCS   := test_core.c $(wildcard $(CORE)/src/*.c)

.PHONY: test clean
test: test_core
	./test_core

test_core: $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -rf test_core test_core.dSYM
