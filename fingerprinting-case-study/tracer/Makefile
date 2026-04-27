CC      = cc
CFLAGS  = -O2 -Wall -Wextra
LDFLAGS = -lpthread -lm

all: compressor-trace

compressor-trace: compressor-trace.c common.h pressure.h
	$(CC) $(CFLAGS) -o $@ compressor-trace.c $(LDFLAGS)

clean:
	rm -f compressor-trace

.PHONY: all clean
