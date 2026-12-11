CC       = cc
CFLAGS   = -O2 -Wall -Iinclude -I../include
LDFLAGS  = -lpthread -lm

SRCDIR   = src
INCDIR   = include
SHARED   = ../include
BUILDDIR = build

HEADERS  = $(wildcard $(INCDIR)/*.h) $(wildcard $(SHARED)/*.h)

TARGETS  = attacker victim

ATTACKER_OBJS = \
	$(BUILDDIR)/attacker.o \
	$(BUILDDIR)/attack_stages.o

VICTIM_OBJS = \
	$(BUILDDIR)/victim.o

all: $(addprefix $(BUILDDIR)/,$(TARGETS))

$(BUILDDIR)/attacker: $(ATTACKER_OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(ATTACKER_OBJS) $(LDFLAGS)

$(BUILDDIR)/victim: $(VICTIM_OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(VICTIM_OBJS) $(LDFLAGS)

$(BUILDDIR)/%.o: $(SRCDIR)/%.c $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
