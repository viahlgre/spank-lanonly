/*
 * spank_lanonly.c
 *
 * Slurm SPANK plugin restricting job network egress to localhost and RFC1918
 * addresses, using an embedded BPF skeleton.
 *
 * Opt-in: sbatch --no-internet ... (or srun/salloc --no-internet ...)
 *
 * The restriction is applied to the job cgroup from slurmstepd, before the
 * task is spawned. The cgroup holds its own reference to the program. This
 * means no pinning, daemon, or explicit detach is needed. The program goes
 * away when the job's cgroup is gone.
 *
 * Requires: cgroup v2 task plugin (job_<id> cgroup), root in slurmstepd.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#include <slurm/spank.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "lanonly.skel.h"

SPANK_PLUGIN(lanonly, 1);

/* Name the BPF program carries in the kernel (BPF_OBJ_NAME_LEN - 1 chars). */
#define PROG_NAME "lanonly"

/* Job-environment variable used to carry the opt-in from the submission
 * context (sbatch/salloc/srun) into slurmstepd on every node. */
#define JOB_ENV_FLAG "SLURM_LANONLY_NO_INTERNET"

/* Mount point of the unified hierarchy inside the stepd's namespace.
 * Overridable at compile time so the discovery logic can be tested against a
 * synthetic tree. */
#ifndef CGROUP_ROOT
#define CGROUP_ROOT "/sys/fs/cgroup"
#endif

/* Optional plugstack.conf argument: exact job cgroup path template, %j
 * expanded to the job id. Only needed on hosts where automatic discovery
 * fails; see find_job_cgroup(). */
static char *jobcg_fmt;

/* What to do when a job asked for the restriction but it could not be applied?
 * Fail closed by default. A job running unrestricted after asking not to is
 * considered worse than a job that does not run. on_error=warn in plugstack.conf
 * keeps the step alive for debugging. */
static bool on_error_fail = true;

/* Step id of the step being launched, for %s in the template. */
static uint32_t cur_stepid;

/* Set by the option callback when --no-internet is parsed. The callback is used
 * to notice the option at submission time: spank_option_getopt() is documented
 * as callable from job_prolog, local_user_init, user_init, task_init(_privileged),
 * task_exit and job_epilog, but not from slurm_spank_init_post_opt, where it
 * returns ESPANK_NOT_AVAIL. */
static bool opt_seen;

static int opt_cb(int val, const char *optarg, int remote)
{
	(void) val;
	(void) optarg;
	(void) remote;
	opt_seen = true;
	return ESPANK_SUCCESS;
}

static struct spank_option opts[] = {
	{ "no-internet", NULL,
	  "Restrict this job's network egress to localhost and RFC1918 addresses",
	  0, 0, opt_cb },
	SPANK_OPTIONS_TABLE_END
};

/* ------------------------------------------------------------------ */
/* logging                                                            */
/* ------------------------------------------------------------------ */

/* libbpf logs (including the verifier log) go to Slurm's debug log, are
 * verbose, multi-line, and needed only when diagnosing a problem. */

static int libbpf_log(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	char buf[1024];
	int n;

	if (level == LIBBPF_DEBUG)
		return 0;
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	if (n > 0) {
		buf[strcspn(buf, "\n")] = '\0';
		slurm_debug("lanonly: libbpf: %s", buf);
	}
	return n;
}

static void libbpf_log_once(void)
{
	static bool done;

	if (!done) {
		libbpf_set_print(libbpf_log);
		done = true;
	}
}

static bool lanonly_requested(spank_t sp);
static int lanonly_apply(spank_t sp);

/* ------------------------------------------------------------------ */
/* job cgroup discovery                                               */
/* ------------------------------------------------------------------ */

static bool is_dir(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Path of this process's cgroup in the unified (v2) hierarchy, e.g.
 * "/system.slice/slurmstepd.scope/job_42/step_3". Returns -ENOENT when the
 * unified hierarchy is absent, i.e. the host is not on cgroup v2. */
static int read_self_cgroup(char *out, size_t outlen)
{
	FILE *f;
	char line[PATH_MAX + 64];
	const char *p;
	int rc = -ENOENT;

	f = fopen("/proc/self/cgroup", "r");
	if (!f)
		return -errno;

	while (fgets(line, sizeof(line), f)) {
		size_t n;

		if (strncmp(line, "0::", 3) != 0)
			continue;
		p = line + 3;
		n = strcspn(p, "\n");
		if (n >= outlen)
			n = outlen - 1;
		memcpy(out, p, n);
		out[n] = '\0';
		if (out[0] == '/')
			rc = 0;
		break;
	}

	fclose(f);
	return rc;
}

/* This process's cgroup, as an absolute path under CGROUP_ROOT. */
static int self_cgroup_abs(char *out, size_t outlen)
{
	char own[PATH_MAX];
	int rc = read_self_cgroup(own, sizeof(own));

	if (rc < 0)
		return rc;
	if (snprintf(out, outlen, "%s%s", CGROUP_ROOT, own) >= (int)outlen)
		return -ENAMETOOLONG;
	return 0;
}

/* Expand the configured template. Called when jobcg_fmt is set. A configured
 * template is authoritative and not naming a real directory is an error */
static int cgroup_from_template(uint32_t jobid, char *out, size_t outlen)
{
	const char *p;
	size_t o = 0;

	for (p = jobcg_fmt; *p; p++) {
		if (p[0] == '%' && (p[1] == 'j' || p[1] == 's')) {
			/* %j job id, %s step id: attaching at job_%j/step_%s
			 * places the filter below a stepd that lives at job level. */
			int n = snprintf(out + o, outlen - o, "%u",
					 p[1] == 'j' ? jobid : cur_stepid);
			if (n < 0 || (size_t)n >= outlen - o)
				return -ENAMETOOLONG;
			o += n;
			p++;
		} else {
			if (o + 1 >= outlen)
				return -ENAMETOOLONG;
			out[o++] = *p;
		}
	}
	out[o] = '\0';
	return is_dir(out) ? 0 : -ENOENT;
}

/* In the latest layout there seems to be no job_<id> directory. The job cgroup is
 * named by SLUID and holds step_<n> directories beneath it like so:
 *
 *  .../slurmstepd.scope/<SLUID>/step_0/user/task_special
 *
 * So the job cgroup is the path truncated at the outermost step component, which
 * is the same as prolog would need to do with ${cg%%/step_extern*}. Matching any
 * step name (step_extern, step_batch, step_<n>) is version-agnostic about the job
 * level being called by job_<id> or <SLUID>. */
static int cgroup_from_step_component(const char *path, char *out, size_t outlen)
{
	const char *p = path;

	while ((p = strstr(p, "/step_")) != NULL) {
		const char *q = p + 6;

		/* step_<digits> or step_extern/step_batch */
		if (strncmp(q, "extern", 6) && strncmp(q, "batch", 5)) {
			const char *d = q;

			while (*d >= '0' && *d <= '9')
				d++;
			if (d == q)
				goto next; /* not a step component */
			q = d;
		} else {
			q += (*q == 'e') ? 6 : 5;
		}
		if (*q != '/' && *q != '\0')
			goto next;

		{
			size_t n = (size_t)(p - path);

			if (n == 0 || n >= outlen)
				return -ENAMETOOLONG;
			memcpy(out, path, n);
			out[n] = '\0';
			if (is_dir(out))
				return 0;
		}
next:
		p += 6;
	}

	return -ENOENT;
}

/* Does this path contain a /job_<n> component other than the one we want?
 * Guards against attaching the filter to a neighbour's job cgroup. */
static bool self_job_mismatch(const char *path, const char *needle)
{
	const char *p = path;
	size_t nlen = strlen(needle);

	while ((p = strstr(p, "/job_")) != NULL) {
		if (strncmp(p, needle, nlen) != 0 ||
		    (p[nlen] != '/' && p[nlen] != '\0'))
			return true;
		p += 5;
	}
	return false;
}

/* Locate the job's cgroup directory, given the stepd's own cgroup path as
 * reported by /proc/self/cgroup (relative to the cgroup namespace root).
 *
 * The stepd is normally inside the job cgroup (job_<id>/step_<n>). Walk up
 * looking for a "job_<id>" path * component. Systemd layouts may put the
 * stepd in a scope *above* the job cgroup instead, so fall back to appending
 * /job_<id> to each of our ancestors. Split out from the caller so it can
 * be tested against synthetic hierarchies (see t/find_cgroup_test.c).
 */
static int find_job_cgroup_in(const char *own, uint32_t jobid,
			      char *out, size_t outlen)
{
	char path[PATH_MAX], needle[64], cand[PATH_MAX], trypath[PATH_MAX];
	const size_t rootlen = strlen(CGROUP_ROOT);
	char *p, *slash;
	int rc;

	if (snprintf(path, sizeof(path), "%s%s", CGROUP_ROOT, own) >= (int)sizeof(path))
		return -ENAMETOOLONG;

	snprintf(needle, sizeof(needle), "/job_%u", jobid);

	/* If we are inside some other job's cgroup, the caller's assumptions do
	 * not hold. Refuse to not to attach the filter to a neighbouring job.
	 * This must run before the step rule below, which cannot check the job id
	 * (the new layout names the job cgroup by SLUID, so not job id). */
	if (self_job_mismatch(path, needle))
		return -EINVAL;

	/* 0: SLUID layout -- no job_<id> to look for, just truncate at the step */
	if (cgroup_from_step_component(path, out, outlen) == 0)
		return 0;

	/* 1: our cgroup is at or below the job cgroup */
	for (p = path; (p = strstr(p, needle)) != NULL; p++) {
		size_t end = (size_t)(p - path) + strlen(needle);
		char saved = path[end];

		/* reject job_420 when looking for job_42 */
		if (saved != '/' && saved != '\0')
			continue;
		path[end] = '\0';
		rc = is_dir(path) ? 0 : -ENOENT;
		if (rc == 0) {
			snprintf(out, outlen, "%s", path);
			return 0;
		}
		path[end] = saved;
	}

	/* 2: the job cgroup is a child of one of our ancestors -- including our
	 * own cgroup, for layouts that put the stepd directly in
	 * slurmstepd.scope and create job_<id> below it */
	snprintf(cand, sizeof(cand), "%s", path);
	for (;;) {
		if (snprintf(trypath, sizeof(trypath), "%s/job_%u", cand, jobid) >= (int)sizeof(trypath))
			break;
		if (is_dir(trypath)) {
			snprintf(out, outlen, "%s", trypath);
			return 0;
		}
		slash = strrchr(cand, '/');
		if (!slash || slash <= cand + rootlen)
			break;
		*slash = '\0';
	}

	return -ENOENT;
}

static int find_job_cgroup(uint32_t jobid, char *out, size_t outlen)
{
	char own[PATH_MAX];
	int rc;

	/* An configured template wins and a typo in plugstack.conf does
	 * not silently fall back to discovery. */
	if (jobcg_fmt)
		return cgroup_from_template(jobid, out, outlen);

	rc = read_self_cgroup(own, sizeof(own));
	if (rc < 0)
		return rc;

	return find_job_cgroup_in(own, jobid, out, outlen);
}

/* ------------------------------------------------------------------ */
/* BPF attach                                                         */
/* ------------------------------------------------------------------ */

/* Is this plugin already attached to the cgroup? 1 = yes, 0 = no, <0 = err.
 *
 * Matched on program type and name. Identity is by name rather than by tag
 * because the tag of a program we have not loaded yet is unknown, and loading
 * it (verifier time, however brief) is the cost this avoids: with per-task
 * callbacks, only the first task of the job pays for the load.
 */
static int already_attached(int cg_fd)
{
	__u32 *ids = NULL, cnt = 0;
	int i, rc = 0;

	if (bpf_prog_query(cg_fd, BPF_CGROUP_INET_EGRESS, 0, NULL, NULL, &cnt) < 0)
		return -errno;
	if (cnt == 0)
		return 0;

	ids = calloc(cnt, sizeof(*ids));
	if (!ids)
		return -ENOMEM;

	if (bpf_prog_query(cg_fd, BPF_CGROUP_INET_EGRESS, 0, NULL, ids, &cnt) < 0) {
		rc = -errno;
		goto out;
	}

	for (i = 0; i < (int)cnt; i++) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);
		int fd;

		fd = bpf_prog_get_fd_by_id(ids[i]);
		if (fd < 0)
			continue;
		if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0 &&
		    info.type == BPF_PROG_TYPE_CGROUP_SKB &&
		    strncmp((const char *)info.name, PROG_NAME, BPF_OBJ_NAME_LEN) == 0)
			rc = 1;
		close(fd);
		if (rc == 1)
			break;
	}

out:
	free(ids);
	return rc;
}

static int load_and_attach(int cg_fd)
{
	struct lanonly *skel;
	int fd, rc = 0;

	errno = 0;
	skel = lanonly__open_and_load();
	if (!skel)
		return -(errno ? errno : EIO);

	fd = bpf_program__fd(skel->progs.lanonly);
	if (fd < 0) {
		rc = -EINVAL;
	} else if (bpf_prog_attach(fd, cg_fd, BPF_CGROUP_INET_EGRESS,
				   BPF_F_ALLOW_MULTI) < 0) {
		/* EEXIST: this very program object is already attached, which
		 * is the outcome we want. Everything else is a real failure. */
		if (errno != EEXIST)
			rc = -errno;
	}

	/* The cgroup holds its own reference: the program stays attached
	 * after the skeleton is destroyed. This is the whole point -- no
	 * pin, no loader process, no detach. */
	lanonly__destroy(skel);
	return rc;
}

/* Attach the egress filter to the job's cgroup. Called from the task callback
 * only so that the job cgroup actually exist, whereas the job-prolog hook runs
 * before it is created */
static int lanonly_apply(spank_t sp)
{
	uint32_t jobid = 0;
	char jobcg[PATH_MAX];
	static bool done; /* one stepd serves one step of one job */
	int cg_fd, rc;

	if (done)
		return 0;

	if (spank_get_item(sp, S_JOB_ID, &jobid) != ESPANK_SUCCESS)
		return -EINVAL;
	(void) spank_get_item(sp, S_JOB_STEPID, &cur_stepid);

	if (jobcg_fmt) {
		rc = cgroup_from_template(jobid, jobcg, sizeof(jobcg));
	} else {
		/* Slurm places us inside the job's cgroup, so walking up our own
		 * path is the reliable answer -- what prolog.sh relied on. */
		rc = find_job_cgroup(jobid, jobcg, sizeof(jobcg));
	}
	if (rc < 0) {
		char self[PATH_MAX];

		if (self_cgroup_abs(self, sizeof(self)) == 0)
			slurm_error("lanonly: job %u: no cgroup found near %s (%s)",
				    jobid, self, strerror(-rc));
		else
			slurm_error("lanonly: job %u: no cgroup found (%s)",
				    jobid, strerror(-rc));
		return rc;
	}

	/* The stepd must talk to srun (pty, I/O, launch messages). If the process
	 * doing the attaching is itself inside the cgroup being filtered, its own
	 * packets are filtered too and the step's transport dies. */
	{
		char self[PATH_MAX];
		bool logged = false;

		if (self_cgroup_abs(self, sizeof(self)) == 0) {
			size_t n = strlen(jobcg);
			bool inside = !strncmp(self, jobcg, n) &&
				      (self[n] == '/' || self[n] == '\0');

			slurm_info("lanonly: job %u cgroup %s (we are in %s)",
				   jobid, jobcg, self);
			logged = true;
			if (inside)
				slurm_info("lanonly: %s is inside %s: our own "
					   "traffic is filtered too, which is normal "
					   "on this layout. Loopback is allowed, so "
					   "control traffic to srun is unaffected; if "
					   "a step fails to launch, this is why.",
					   self, jobcg);
		}
		if (!logged)
			slurm_info("lanonly: job %u cgroup %s", jobid, jobcg);
	}

	cg_fd = open(jobcg, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cg_fd < 0)
		return -errno;

	libbpf_log_once();

	rc = already_attached(cg_fd);
	if (rc == 1) {
		slurm_debug("lanonly: job %u already filtered", jobid);
		rc = 0;
	} else if (rc == 0) {
		rc = load_and_attach(cg_fd);
		if (rc == 0)
			slurm_info("lanonly: job %u filter attached", jobid);
	}

	close(cg_fd);
	if (rc == 0)
		done = true;
	return rc;
}

/* ------------------------------------------------------------------ */
/* SPANK callbacks                                                    */
/* ------------------------------------------------------------------ */

static bool is_client_context(spank_context_t ctx)
{
	return ctx == S_CTX_ALLOCATOR || ctx == S_CTX_LOCAL || ctx == S_CTX_REMOTE;
}

/* Set when plugstack.conf contains something we cannot deal with. Only recorded,
 * and not from slurm_spank_init(). When the plugin is loaded as * "optional", an
 * init failure would let Slurm drop the plugin and run restricted jobs * unrestricted,
 * silently. It is enforced instead at attach time, where it can stop a job that asked
 * for the restriction and leave the others alone. */
static bool config_error;

int slurm_spank_init(spank_t sp, int ac, char **av)
{
	int i;

	for (i = 0; i < ac; i++) {
		if (!strncmp(av[i], "on_error=", 9)) {
			if (!strcmp(av[i] + 9, "fail")) {
				on_error_fail = true;
			} else if (!strcmp(av[i] + 9, "warn")) {
				on_error_fail = false;
			} else {
				slurm_error("lanonly: on_error must be \"fail\" or "
					    "\"warn\", not \"%s\"", av[i] + 9);
				config_error = true;
			}
		} else if (!strncmp(av[i], "job_cgroup=", 11)) {
			free(jobcg_fmt);
			jobcg_fmt = strdup(av[i] + 11);
			if (!jobcg_fmt) {
				config_error = true;
				return ESPANK_SUCCESS;
			}
		} else {
			slurm_error("lanonly: unknown plugin argument \"%s\"", av[i]);
			config_error = true;
		}
	}

	if (is_client_context(spank_context())) {
		/* Contexts: 1 local (srun), 2 remote (srun remote), 3 allocator
		 * (sbatch/salloc). */
		return spank_option_register(sp, opts);
	}

	/* Any other context is a daemon: 4 slurmd proper, 5 job script.  Say so
	 * at info level, once per load, so that "is the plugin loaded on this
	 * node at all?" is answerable from the log without guessing. */
	slurm_info("lanonly: plugin loaded in daemon context %d",
		   (int) spank_context());

	return ESPANK_SUCCESS;
}

/* Runs in the submission command after option parsing: record the opt-in in
 * the job environment, which Slurm propagates to slurmstepd on every node. */
int slurm_spank_init_post_opt(spank_t sp, int ac, char **av)
{
	(void) ac;
	(void) av;

	if (!is_client_context(spank_context()))
		return ESPANK_SUCCESS;

	/* opt_cb() saw the option while the command line was parsed. */
	if (!opt_seen)
		return ESPANK_SUCCESS;

	/* Job control environment: the documented channel to carry a decision
	 * from the submission context to the job's prolog, epilog and stepds. */
	if (spank_job_control_setenv(sp, JOB_ENV_FLAG, "1", 1) != ESPANK_SUCCESS) {
		/* Fail closed: a job the user asked to restrict must not run
		 * unrestricted because we could not record the request. */
		slurm_error("lanonly: could not record --no-internet for this job");
		return -1;
	}

	slurm_debug("lanonly: --no-internet recorded in the job control environment");
	return ESPANK_SUCCESS;
}

/* Did this job ask to be restricted? Tries every channel that can carry the
 * request into slurmstepd, innermost first, and reports which one answered:
 * a job must never end up unrestricted just because the one channel I believed
 * in turned out to be empty. */
/* The request signal, read from our own environment. spank_job_control_setenv()
 * exports the variable as SPANK_<name>, including into the environment of the
 * job-prolog process, so this is the one channel that works everywhere. */
static bool env_flag_set(void)
{
	const char *v = getenv("SPANK_" JOB_ENV_FLAG);

	if (v && !strcmp(v, "1"))
		return true;
	v = getenv(JOB_ENV_FLAG);
	return v && !strcmp(v, "1");
}

static bool lanonly_requested(spank_t sp)
{
	spank_context_t ctx = spank_context();
	char *optarg = NULL;
	char buf[32];
	bool via_env = env_flag_set();
	bool via_getopt = false, via_jobctl = false, via_jobenv = false;

	/* The environment answers first and cheaply: spank_job_control_setenv()
	 * exports the variable as SPANK_<name> into the prolog environment, which
	 * is the only channel the documentation sanctions for that context
	 * ("read them with getenv(3), since spank_getenv is not available"). */
	if (via_env)
		return true;

	/* Documented as *required* for the job_script context, and valid in
	 * task_init_privileged too: Slurm forwards an option given to
	 * srun/salloc/sbatch down to slurmd for exactly this purpose. */
	via_getopt = spank_option_getopt(sp, &opts[0], &optarg) == ESPANK_SUCCESS;

	/* The job-environment accessors are only safe in a real task context.
	 * spank_job_control_getenv() faults in the prolog process on this build
	 * (dlclose(NULL) inside dyn_spank_get_job_env), taking the prolog and the
	 * job with it, so gate them structurally on S_TASK_ID resolving. */
	if (ctx == S_CTX_REMOTE) {
		int taskid = -1;

		if (spank_get_item(sp, S_TASK_ID, &taskid) == ESPANK_SUCCESS) {
			via_jobctl = spank_job_control_getenv(sp, JOB_ENV_FLAG, buf,
							      (int)sizeof(buf))
				     == ESPANK_SUCCESS && !strcmp(buf, "1");
			via_jobenv = spank_getenv(sp, "SPANK_" JOB_ENV_FLAG, buf,
						  (int)sizeof(buf))
				     == ESPANK_SUCCESS && !strcmp(buf, "1");
		}
	}

	slurm_debug("lanonly: request seen by env=%d getopt=%d jobctl=%d jobenv=%d "
		    "(context %d)", via_env, via_getopt, via_jobctl, via_jobenv,
		    (int)ctx);

	return via_getopt || via_jobctl || via_jobenv;
}

/* Called in slurmstepd, as root, immediately before each task is spawned.
 * Per task, not per step, hence the already_attached() short-circuit. */
int slurm_spank_task_init_privileged(spank_t sp, int ac, char **av)
{
	int rc;

	(void) ac;
	(void) av;

	/* Entry marker: distinguishes "callback never called" (e.g. for the batch
	 * script's extern step) from "callback called but the request never
	 * arrived". Visible with SlurmdDebug=debug. */
	slurm_debug("lanonly: task_init_privileged: context=%d remote=%d",
		    (int) spank_context(), spank_remote(sp));

	/* The plugin is also loaded by srun/sbatch/salloc/slurmctld but must not
	 * attach outside the compute-node stepd and spank_remote() checks that. */
	if (!spank_remote(sp))
		return ESPANK_SUCCESS;

	if (!lanonly_requested(sp))
		return ESPANK_SUCCESS;

	if (config_error) {
		slurm_error("lanonly: --no-internet requested but the plugin "
			    "configuration is invalid");
		if (on_error_fail) {
			slurm_spank_log("lanonly: plugin misconfigured, refusing to "
					"run this step unrestricted");
			return -1;
		}
		return ESPANK_SUCCESS;
	}

	/* The only attach point. The job cgroup is guaranteed to exist here, and
	 * the filter takes effect for every task of the job through the cgroup
	 * hierarchy, including steps launched later. */
	rc = lanonly_apply(sp);
	if (rc < 0) {
		slurm_error("lanonly: cannot restrict job network: %s", strerror(-rc));
		if (on_error_fail) {
			/* Fail closed. This aborts the step deliberately, and it is
			 * the only thing that makes the restriction mandatory. */
			slurm_spank_log("lanonly: cannot enforce --no-internet (%s); "
					"refusing to run this step",
					strerror(-rc));
			return -1;
		}
		slurm_spank_log("lanonly: requested --no-internet but is not "
				"filtered (%s); continuing because on_error=warn",
				strerror(-rc));
	}

	return ESPANK_SUCCESS;
}
