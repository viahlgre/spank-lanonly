# lanonly

`lanonly` is a [Slurm SPANK plugin](https://slurm.schedmd.com/spank.html) which allows users to block internet access of
selected Slurm jobs on demand. It uses [Linux eBPF](https://docs.kernel.org/bpf/) to load a simple, safe and
performant executable bytecode program into the kernel for controlling egress
traffic from job's cgroups. The eBPF checking is attached only to the jobs that
request the blocking. The command-line argument is added to the Slurm commands
via the SPANK plugin API.

```sh
srun --no-internet -n 4 ./train.py
sbatch --no-internet job.sh
```

Inside a `--no-internet` job, network egress is limited to loopback and the
local networks. Everything else is dropped. Because the restriction is enforced
by the eBPF program, `iptables`, namespace or network device masking is not
involved, and all steps of the job are covered. The only required piece is a
single SPANK plugin shared object file loaded through Slurm's `plugstack.conf`.

Jobs that do not pass `--no-internet` are not affected.

## Deployment

Build requirements: `clang`, `libbpf` headers, `bpftool` (build time only), and
Slurm's `spank.h`. The plugin should be built against the headers of the Slurm
version it will be used with.

```sh
make                   # lanonly.bpf.c -> BPF object -> skeleton -> lanonly.so
make check-deps        # check that all dependencies are available

sudo make install SLURM_LIBDIR=/usr/lib64/slurm
```

Load the plugin by adding it to `plugstack.conf` in the same directory as
`slurm.conf` on all nodes.

```
optional /usr/lib64/slurm/lanonly.so on_error=fail
```

After adding the configuration and restarting slurmd, confirm it works, for
example, with:

```sh
srun --no-internet -n 1 bash -c 'curl -m5 -sS https://yle.fi/; echo rc=$?'
srun --no-internet -n 1 ping -c1 10.0.0.1     # local, must still work
```

- `optional`: a plugin fault is ignored. Optionally, use "required".
- `on_error=fail` (default): if a job asks for the restriction and it cannot be
  applied, the step is refused. `on_error=warn` runs it unrestricted and logs
  why; only for debugging.
- `job_cgroup=<template>`: where this node keeps job cgroups. Only needed on
  hosts where the automatic discovery fails. `%j` expands to the job id and
  `%s` to the step id. Example use:
  `job_cgroup=/sys/fs/cgroup/system.slice/slurmstepd.scope/job_%j`

An argument the plugin does not recognize is logged and remembered, and a step
that then asks for the restriction is refused (or, with `on_error=warn`, run
unrestricted), rather than the argument being quietly ignored.

## Limitations

- The allowlist is fixed in the BPF program. It is loopback plus RFC1918
  (`10/8`, `172.16/12`, `192.168/16`) and, for IPv6, `::1`, `fe80::/10` and
  `fc00::/7`. There is no per-job or per-site configuration of it yet, so a job
  cannot be given a narrower or wider set. Adding site-wide config is next in
  the TODO list. (`job_cgroup=` in Deployment configures where the cgroup is,
  not what the allowlist is.)
- Enforcement is at the job cgroup, so a request always applies to the whole
  job. **A step that asks for it late restricts the rest of the job as well.**
  A `step_`-level `job_cgroup=` template narrows the attach to one step and so
  gives up that whole-job guarantee; treat it as a last resort, not a knob.
- Works only with cgroup v2.
- Blocked traffic is dropped, not rejected: connections time out rather than
  failing immediately.
- The program is IPv4/IPv6-address-based, so names can't be used.
- Local DNS is not blocked, and deliberate use of a proxy service would allow
  reaching the internet. So it is possible to allow specific traffic by running
  a separate proxy service inside the system. DNS queries could be used to
  establish a covert side channel.
- Distribution packaging files do not yet exist in this repository.

## Internals

The BPF side (`lanonly.bpf.c`) is one `cgroup_skb/egress` program: read the
packet's version and destination, allow loopback and private ranges, return `0`
(drop) for everything else. It has no maps and no shared state. The allowlist
is currently compiled in.

Everything is linked into a single plugin shared object. `lanonly.bpf.c` is first
compiled as a BPF object, and `bpftool gen skeleton` turns that object into a
C header holding the program's instruction bytes. `spank_lanonly.c` includes that
header and `#include`s its own BPF program as an array, so `lanonly.so` is the
whole final product. This means no need for a pinned program in `/sys/fs/bpf`,
no `bpftool` at runtime, no systemd unit, and nothing to clean up. `libbpf` loads
the program on demand.

The SPANK side (`spank_lanonly.c`) is loaded by Slurm with the rest of the
plugin stack, and registers the `--no-internet` option, which Slurm then accepts
on `srun`, `sbatch` and `salloc`.

When a step starts, `slurm_spank_task_init_privileged` runs in `slurmstepd` as
root, just before the task's privileges are dropped. If the job asked for the
restriction, the plugin finds the job's cgroup from its `/proc/self/cgroup`,
truncated at the `step_*` component (or takes it from `job_cgroup=`, when that
is configured) and attaches the program to it with `BPF_F_ALLOW_MULTI`, so it
coexists with any other cgroup filter. Verified against `.../job_<id>/step_0/...`
(Slurm 25.05.9) and `.../<SLUID>/step_0/...` (26.05.5); both reduce to the parent
of `step_*`.

Because the attach is at the job cgroup, one attach covers every task and every
step of the job through the cgroup hierarchy. A second step re-derives the same
cgroup, finds the program already attached by name and type, and does nothing.

If the attach fails, the step is refused (`on_error=fail`) so that the job is not
silently left unrestricted.

