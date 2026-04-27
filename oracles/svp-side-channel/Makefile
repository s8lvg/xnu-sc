CC      = clang
CFLAGS  = -O2 -Wall -Wextra -I include \
          -I ../compression-side-channel/include \
          -I ../compression-side-channel/lib/wkdm

SRCDIR  = src
BUILDDIR= build

TARGETS = $(BUILDDIR)/victim $(BUILDDIR)/attacker

all: $(TARGETS)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/victim: $(SRCDIR)/victim.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILDDIR)/attacker: $(SRCDIR)/attacker.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
