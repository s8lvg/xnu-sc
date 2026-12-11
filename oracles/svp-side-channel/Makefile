CC      = clang
CFLAGS  = -O2 -Wall -Wextra -Iinclude -I../include

SRCDIR  = src
INCDIR  = include
SHARED  = ../include
BUILDDIR= build

HEADERS = $(wildcard $(INCDIR)/*.h) $(wildcard $(SHARED)/*.h)

TARGETS = $(BUILDDIR)/victim $(BUILDDIR)/attacker

all: $(TARGETS)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/victim: $(SRCDIR)/victim.c $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILDDIR)/attacker: $(SRCDIR)/attacker.c $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
