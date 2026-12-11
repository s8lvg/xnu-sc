CC = cc
CFLAGS = -O2 -Wall -Ilib
LDFLAGS = -lpthread -lm

BUILDDIR = build
SRCDIR = src
LIBDIR = lib/wkdm

TARGETS = sim

all: $(addprefix $(BUILDDIR)/,$(TARGETS))

$(BUILDDIR)/sim: $(SRCDIR)/sim.c $(LIBDIR)/wkdm.c $(LIBDIR)/wkdm.h | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(SRCDIR)/sim.c $(LIBDIR)/wkdm.c $(LDFLAGS)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
