CC       = cc
CFLAGS   = -O2 -Wall -Iinclude -Ilib
LDFLAGS  = -lpthread -lm

SRCDIR   = src
INCDIR   = include
LIBDIR   = lib/wkdm
BUILDDIR = build

WKDM     = $(LIBDIR)/wkdm.c
WKDM_H   = $(LIBDIR)/wkdm.h
HEADERS  = $(wildcard $(INCDIR)/*.h)

TARGETS  = attacker victim

WKDM_OBJ = $(BUILDDIR)/wkdm.o

ATTACKER_OBJS = \
	$(BUILDDIR)/attacker.o \
	$(BUILDDIR)/attack_stages.o \
	$(WKDM_OBJ)

VICTIM_OBJS = \
	$(BUILDDIR)/victim.o \
	$(WKDM_OBJ)

all: $(addprefix $(BUILDDIR)/,$(TARGETS))

$(BUILDDIR)/attacker: $(ATTACKER_OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(ATTACKER_OBJS) $(LDFLAGS)

$(BUILDDIR)/victim: $(VICTIM_OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -o $@ $(VICTIM_OBJS) $(LDFLAGS)


$(WKDM_OBJ): $(WKDM) $(WKDM_H) | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $(WKDM)

$(BUILDDIR)/%.o: $(SRCDIR)/%.c $(WKDM_H) $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

clean:
	rm -rf $(BUILDDIR)

.PHONY: all clean
