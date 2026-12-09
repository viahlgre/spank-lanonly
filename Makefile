CC      ?= gcc
CLANG   ?= clang
BPFTOOL ?= bpftool

# Slurm's $includedir/slurm/spank.h, is included by the plugin as
# <slurm/spank.h>. Override is needed only if headers are elsewhere,
# e.g. SLURM_CPPFLAGS=-I/opt/slurm/include.

SLURM_CPPFLAGS ?=
SLURM_LIBDIR   ?= /usr/lib64/slurm

MULTIARCH := $(shell $(CC) -print-multiarch)
BPF_CFLAGS := $(shell pkg-config --cflags libbpf)
BPF_LIBS   := $(shell pkg-config --libs libbpf)

CFLAGS += -O2 -g -std=gnu99 -Wall -Wextra -fPIC
CFLAGS += $(shell pkg-config --cflags libbpf)

PLUGIN = lanonly.so

# Avoid failed skeleton generation leaving an empty header behind as
# it would be mistakenly considered to be up to date.

.DELETE_ON_ERROR:

all: $(PLUGIN)

lanonly.bpf.o: lanonly.bpf.c
	$(CLANG) -O2 -g -target bpf -I/usr/include/$(MULTIARCH) -c $< -o $@

# Write to a temporary name and rename so that bpftool's failures are not
# mistaken for a valid newer header.

lanonly.skel.h: lanonly.bpf.o
	$(BPFTOOL) gen skeleton $< name lanonly > $@.tmp
	mv $@.tmp $@

$(PLUGIN): spank_lanonly.c lanonly.skel.h
	$(CC) $(CFLAGS) $(SLURM_CPPFLAGS) -shared -o $@ spank_lanonly.c $(BPF_LIBS)

# Symbols (slurm_*, spank_*) are resolved by the daemon that loads the plugin,
# so -lslurm or --no-undefined linking against a real libslurm would bind us to
# one Slurm build which is not what we want.

check-deps:
	@echo "libbpf:    $$(pkg-config --modversion libbpf 2>/dev/null || echo MISSING)"
	@echo "multiarch: $(MULTIARCH)"
	@printf '#include <slurm/spank.h>\nint main(void){return 0;}\n' \
	    | $(CC) $(SLURM_CPPFLAGS) -xc -fsyntax-only - >/dev/null 2>&1 \
	    && echo "spank.h:   OK" \
	    || echo "spank.h:   MISSING (set SLURM_CPPFLAGS to the dir holding slurm/spank.h)"
	@command -v $(BPFTOOL) >/dev/null && echo "bpftool:   $$(command -v $(BPFTOOL))" \
	    || echo "bpftool:   MISSING (build-time only)"

install: $(PLUGIN)
	install -D -m 0755 $(PLUGIN) $(SLURM_LIBDIR)/$(PLUGIN)

clean:
	rm -f $(PLUGIN) lanonly.bpf.o lanonly.skel.h lanonly.skel.h.tmp t/find_cgroup_test

.PHONY: all clean install check-deps test
