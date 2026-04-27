CC = cc
CFLAGS = -O2 -Wall -Ilib -Isrc
LDFLAGS = -lpthread -lm

BUILDDIR = build
SRCDIR = src
LIBDIR = lib/wkdm

TARGETS = sim test_blind_prefix_scan

all: $(addprefix $(BUILDDIR)/,$(TARGETS))

$(BUILDDIR)/sim: $(SRCDIR)/sim.c $(LIBDIR)/wkdm.c $(LIBDIR)/wkdm.h $(SRCDIR)/common.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(SRCDIR)/sim.c $(LIBDIR)/wkdm.c $(LDFLAGS)

$(BUILDDIR)/test_blind_prefix_scan: $(SRCDIR)/test_blind_prefix_scan.c $(LIBDIR)/wkdm.c $(LIBDIR)/wkdm.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(SRCDIR)/test_blind_prefix_scan.c $(LIBDIR)/wkdm.c $(LDFLAGS)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
