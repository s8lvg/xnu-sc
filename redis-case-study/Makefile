CC       = clang
CFLAGS   = -O2 -Wall -Iinclude -Ilib -I$(shell /opt/homebrew/bin/brew --prefix hiredis)/include
LDFLAGS  = -L$(shell /opt/homebrew/bin/brew --prefix hiredis)/lib -lhiredis -lpthread -lm

SRCDIR   = src
INCDIR   = include
LIBDIR   = lib/wkdm
BUILDDIR = build

WKDM     = $(LIBDIR)/wkdm.c
HEADERS  = $(wildcard $(INCDIR)/*.h) $(LIBDIR)/wkdm.h

TARGETS  = attacker_redis

all: $(addprefix $(BUILDDIR)/,$(TARGETS))

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/wkdm.o: $(WKDM) $(LIBDIR)/wkdm.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILDDIR)/attacker_redis: $(SRCDIR)/attacker_redis.c $(SRCDIR)/attack_stages_redis.c $(BUILDDIR)/wkdm.o $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(SRCDIR)/attacker_redis.c $(SRCDIR)/attack_stages_redis.c $(BUILDDIR)/wkdm.o $(LDFLAGS)

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
