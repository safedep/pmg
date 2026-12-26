//go:build ignore

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * PMG network enforcement. Attached to a cgroup, these programs route the
 * TCP connections of eligible processes to the PMG proxy and deny their UDP
 * to the same ports, so a QUIC client falls back to TCP.
 *
 * The decision for each connect, after the destination port is known to be
 * enforced:
 *
 *   1. another network namespace than the proxy: pass
 *   2. destination in the skip list: pass
 *   3. the daemon's own pid, in the daemon's PID namespace: pass
 *   4. exempt uid, or not an eligible uid: pass
 *   5. exempt executable (dev, inode): pass
 *   6. store the original destination, rewrite to the proxy
 *
 * A TCP connect to a port that is not enforced is never routed and never
 * refused. The programs record the first one of each executable and
 * destination, and count the others, so the daemon can report them.
 *
 * A TCP connect to the proxy's own address is not routed. The programs
 * record who made it, with to_proxy set, so the proxy knows its proxy-aware
 * clients the way it knows its redirected ones. The record follows the
 * policy's user lists. A user the lists keep out of enforcement is not
 * named either.
 *
 * The kernel requires a GPL-compatible licence for bpf_get_current_task_btf.
 * The Go code around these programs stays Apache-2.0.
 */
#include "pmg_bpf.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define CFG_TRACE (1 << 0)
#define CFG_HAS_PROXY6 (1 << 1)
#define CFG_DENY_UDP (1 << 2)
#define CFG_ELIGIBLE_UIDS (1 << 3)

enum action {
	ACT_OTHER_NETNS = 1,
	ACT_SKIP_DST = 2,
	ACT_EXEMPT_DAEMON = 3,
	ACT_EXEMPT_UID = 4,
	ACT_NOT_ELIGIBLE_UID = 5,
	ACT_EXEMPT_EXE = 6,
	ACT_REDIRECT = 7,
	ACT_DENY_UDP = 8,
	ACT_DENY_IPV6 = 9,
	ACT_TO_PROXY = 10,
	ACT_UNROUTED_RECORD = 11,  /* a new key went into unrouted_seen */
	ACT_UNROUTED_DELAYED = 12, /* the ring buffer was full, the record of the key comes at the next connect */
	ACT_MAX = 16,
};

struct cfg {
	__u32 proxy_ip4;    /* network order */
	__u16 proxy_port;   /* network order */
	__u16 flags;        /* CFG_* */
	__u32 daemon_tgid;  /* the only pid that is exempt, in its namespace */
	__u32 pidns_inum;   /* the daemon's PID namespace, ns.inum */
	__u64 netns_cookie; /* only sockets in this namespace are routed */
	__u32 proxy_ip6[4]; /* network order, valid with CFG_HAS_PROXY6 */
};

struct exe_key {
	__u64 dev; /* kernel dev_t: major << 20 | minor */
	__u64 ino;
};

struct skip4_key {
	__u32 prefixlen;
	__u32 addr; /* network order */
};

struct skip6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

/* The destination a client asked for, before the rewrite, and the process
 * that asked. The listener logs the process, so an operator can name the
 * program behind a dropped or blocked connection. */
struct dst {
	__u64 exe_dev; /* of the executable at connect, for the daemon to check the path against */
	__u64 exe_ino;
	__u16 family; /* AF_INET also for an IPv4-mapped IPv6 destination */
	__u16 port;   /* network order */
	__u8 addr[16];
	__u32 tgid;   /* in the daemon's PID namespace, 0 outside it */
	char comm[16];
	__u8 to_proxy; /* the client connected to the proxy itself, nothing was rewritten */
	__u8 _pad[7];
};

/* The source address is part of the key. A connection from another network
 * namespace, or to another listener, can share a source port with a host
 * connection, and must not read its record. */
struct dst_key {
	__u16 family;   /* dst.family */
	__u16 sport;    /* host order */
	__u8 saddr[16]; /* network order, the first 4 bytes for AF_INET */
};

struct exec_event {
	__u64 dev;
	__u64 ino;
	__u32 tgid; /* in the daemon's PID namespace, 0 outside it */
	__u32 _pad;
};

struct event {
	__u32 tgid;
	__u32 uid;
	__u16 family;
	__u16 dport; /* host order */
	__u8 action;
	__u8 proto;
	__u8 _pad[2];
	__u8 dst[16];
	__u64 exe_dev;
	__u64 exe_ino;
	char comm[16];
};

/* One executable and one destination on a port that is not enforced. */
struct unrouted_key {
	__u64 exe_dev;
	__u64 exe_ino;
	__u8 addr[16]; /* network order, the first 4 bytes for AF_INET */
	__u16 family;  /* AF_INET also for an IPv4-mapped IPv6 destination */
	__u16 port;    /* host order */
	__u8 _pad[4];
};

/* Nothing in the daemon reads the value yet. A later read of the map does. */
struct unrouted_val {
	__u64 count;
	__u64 first_ns; /* bpf_ktime_get_ns at the insert */
	__u64 last_ns;
};

/* 72 bytes. With the 8 byte header of a ring buffer record, 1 MiB holds
 * 13,107 records. */
struct unrouted_event {
	struct unrouted_key key;
	__u64 first_ns; /* the first_ns of the map value */
	__u32 tgid;     /* in the daemon's PID namespace, 0 outside it */
	__u32 uid;
	char comm[16];
};

/* The loader sets this to 0 when the kernel refuses the programs with the
 * unrouted record. The verifier then removes the record code, because the
 * value is a constant of the read-only data. */
const volatile __u8 unrouted_on = 1;

/* Ring buffer records are not map values, so BTF only keeps their types
 * when something else references them. bpf2go needs all three. */
const struct event *unused_event __attribute__((unused));
const struct exec_event *unused_exec_event __attribute__((unused));
const struct unrouted_event *unused_unrouted_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg);
} pmg_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
} ports SEC(".maps"); /* key: destination port, host order */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} eligible_uid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} exempt_uid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct exe_key);
	__type(value, __u8);
} exempt_exe SEC(".maps");

/* Executables already reported to the daemon, so each is reported once. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct exe_key);
	__type(value, __u8);
} seen_exe SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 256);
	__type(key, struct skip4_key);
	__type(value, __u8);
} skip4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 256);
	__type(key, struct skip6_key);
	__type(value, __u8);
} skip6 SEC(".maps");

/* The built-in skip list alone. A prefix of the policy inside a built-in
 * range wins the longest prefix match in skip4 and skip6, so those maps
 * cannot tell the two lists apart. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 16);
	__type(key, struct skip4_key);
	__type(value, __u8);
} skip4_builtin SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 16);
	__type(key, struct skip6_key);
	__type(value, __u8);
} skip6_builtin SEC(".maps");

/* Per-socket original destination, written at connect, read in sockops. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct dst);
} orig_dst_sk SEC(".maps");

/* Original destination by (family, source port). The proxy reads and
 * deletes an entry after accept. The LRU evicts entries of connections that
 * never reached the proxy. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct dst_key);
	__type(value, struct dst);
} orig_dst SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} exec_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} events SEC(".maps");

/* Unrouted connections by executable and destination. The LRU evicts the
 * key that was idle for the longest time. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct unrouted_key);
	__type(value, struct unrouted_val);
} unrouted_seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} unrouted_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ACT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline struct cfg *get_cfg(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&pmg_cfg, &key);
}

static __always_inline void count(__u32 action)
{
	__u64 *n = bpf_map_lookup_elem(&stats, &action);
	if (n)
		*n += 1;
}

static __always_inline void fill_exe(struct event *e)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct mm_struct *mm = t->mm;
	if (!mm)
		return;
	struct file *f = mm->exe_file;
	if (!f)
		return;
	struct inode *in = f->f_inode;
	if (!in)
		return;
	e->exe_ino = in->i_ino;
	e->exe_dev = in->i_sb->s_dev;
}

#define MAX_PID_NS_LEVEL 32

/* tgid_in_ns returns the thread group id of the current task as the PID
 * namespace with inode inum numbers it, or 0 when the task has no id there.
 * bpf_get_current_pid_tgid reports the id of the initial namespace, which
 * is not the id the daemon knows when it runs in a container. numbers holds
 * one entry per namespace from the initial one to the task's own, and the
 * daemon's is any of them: a sandboxed child lives one level deeper than
 * the daemon. The search starts at the task's own namespace, the common
 * case. The index is a variable, so the reads go through
 * bpf_probe_read_kernel: the verifier rejects a variable offset on a BTF
 * pointer. */
static __always_inline __u32 tgid_in_ns(__u32 inum)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct pid *pid = t->group_leader->thread_pid;
	if (!pid)
		return 0;
	__u32 level = pid->level;
	if (level > MAX_PID_NS_LEVEL)
		return 0;

	char *numbers = (char *)pid + bpf_core_field_offset(pid->numbers);
	__u32 size = bpf_core_type_size(struct upid);
	for (__u32 i = 0; i <= MAX_PID_NS_LEVEL; i++) {
		if (i > level)
			break;
		struct upid *u = (struct upid *)(numbers + (level - i) * size);
		int nr;
		struct pid_namespace *ns;
		__u32 got;
		if (bpf_probe_read_kernel(&nr, sizeof(nr), &u->nr))
			return 0;
		if (bpf_probe_read_kernel(&ns, sizeof(ns), &u->ns) || !ns)
			return 0;
		if (bpf_probe_read_kernel(&got, sizeof(got), &ns->ns.inum))
			return 0;
		if (got == inum)
			return (__u32)nr;
	}
	return 0;
}

static __always_inline void finish(struct cfg *c, struct event *e, __u8 action)
{
	e->action = action;
	count(action);
	if (!(c->flags & CFG_TRACE))
		return;
	struct event *r = bpf_ringbuf_reserve(&events, sizeof(*r), 0);
	if (!r)
		return;
	__builtin_memcpy(r, e, sizeof(*r));
	bpf_ringbuf_submit(r, 0);
}

static __always_inline int is_mapped_v4(const __u32 ip6[4])
{
	return ip6[0] == 0 && ip6[1] == 0 && ip6[2] == bpf_htonl(0xffff);
}

static __always_inline int in_skip4(__u32 addr)
{
	struct skip4_key k = { .prefixlen = 32, .addr = addr };
	return bpf_map_lookup_elem(&skip4, &k) != 0;
}

/* The address comes from a copy on the stack. A memcpy from the context
 * would be a modified ctx pointer, which the verifier rejects. */
static __always_inline int in_skip6(const __u32 ip6[4])
{
	struct skip6_key k = { .prefixlen = 128 };
	__builtin_memcpy(k.addr, ip6, 16);
	return bpf_map_lookup_elem(&skip6, &k) != 0;
}

static __always_inline int in_skip4_builtin(__u32 addr)
{
	struct skip4_key k = { .prefixlen = 32, .addr = addr };
	return bpf_map_lookup_elem(&skip4_builtin, &k) != 0;
}

static __always_inline int in_skip6_builtin(const __u32 ip6[4])
{
	struct skip6_key k = { .prefixlen = 128 };
	__builtin_memcpy(k.addr, ip6, 16);
	return bpf_map_lookup_elem(&skip6_builtin, &k) != 0;
}

/* identify fills the task fields of the trace event. */
static __always_inline void identify(struct cfg *c, struct event *e)
{
	e->tgid = tgid_in_ns(c->pidns_inum);
	e->uid = bpf_get_current_uid_gid();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline int in_other_netns(struct bpf_sock_addr *ctx, const struct cfg *c)
{
	return c->netns_cookie && bpf_get_netns_cookie(ctx) != c->netns_cookie;
}

/* subject_uid says whether the policy's user lists leave the task subject
 * to enforcement. decide reports the two cases apart, for the trace. */
static __always_inline int subject_uid(const struct cfg *c, const struct event *e)
{
	if (bpf_map_lookup_elem(&exempt_uid, &e->uid))
		return 0;
	if ((c->flags & CFG_ELIGIBLE_UIDS) && !bpf_map_lookup_elem(&eligible_uid, &e->uid))
		return 0;
	return 1;
}

/* decide runs steps 1 to 5 and returns 0 when the connection passes. On a
 * return of 1 the caller routes or denies. The event holds the trace data.
 */
static __always_inline int decide(struct bpf_sock_addr *ctx, struct cfg *c, struct event *e, int skipped)
{
	identify(c, e);

	if (in_other_netns(ctx, c)) {
		finish(c, e, ACT_OTHER_NETNS);
		return 0;
	}
	if (skipped) {
		finish(c, e, ACT_SKIP_DST);
		return 0;
	}

	if (e->tgid == c->daemon_tgid) {
		finish(c, e, ACT_EXEMPT_DAEMON);
		return 0;
	}
	if (bpf_map_lookup_elem(&exempt_uid, &e->uid)) {
		finish(c, e, ACT_EXEMPT_UID);
		return 0;
	}
	if ((c->flags & CFG_ELIGIBLE_UIDS) && !bpf_map_lookup_elem(&eligible_uid, &e->uid)) {
		finish(c, e, ACT_NOT_ELIGIBLE_UID);
		return 0;
	}

	fill_exe(e);
	struct exe_key ek = { .dev = e->exe_dev, .ino = e->exe_ino };
	if (bpf_map_lookup_elem(&exempt_exe, &ek)) {
		finish(c, e, ACT_EXEMPT_EXE);
		return 0;
	}
	return 1;
}

static __always_inline int enforced_port(struct bpf_sock_addr *ctx, struct event *e)
{
	__u16 dport = bpf_ntohs(ctx->user_port);
	e->dport = dport;
	return bpf_map_lookup_elem(&ports, &dport) != 0;
}

static __always_inline void store_dst(struct bpf_sock_addr *ctx, const struct event *e, __u16 family, const void *addr, int len, __u8 to_proxy)
{
	struct dst *d = bpf_sk_storage_get(&orig_dst_sk, ctx->sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!d)
		return;
	d->family = family;
	d->port = ctx->user_port;
	__builtin_memcpy(d->addr, addr, len);
	d->tgid = e->tgid;
	__builtin_memcpy(d->comm, e->comm, sizeof(d->comm));
	d->exe_dev = e->exe_dev;
	d->exe_ino = e->exe_ino;
	d->to_proxy = to_proxy;
}

/* record_client stores who connects to the proxy itself. Nothing is
 * rewritten. Only a TCP socket in the daemon's network namespace counts.
 * In another namespace the proxy's loopback address is that namespace's
 * own. Returns 1 when the connection was the proxy's. */
static __always_inline int record_client(struct bpf_sock_addr *ctx, struct cfg *c, struct event *e, __u16 family, const void *addr, int len)
{
	if (ctx->protocol != IPPROTO_TCP || in_other_netns(ctx, c))
		return 0;
	identify(c, e);
	if (!subject_uid(c, e))
		return 0;
	e->dport = bpf_ntohs(ctx->user_port);
	fill_exe(e);
	store_dst(ctx, e, family, addr, len, 1);
	finish(c, e, ACT_TO_PROXY);
	return 1;
}

/* record_unrouted counts a TCP connect to a port that is not enforced. It
 * sends one record for a new executable and destination. It follows the
 * daemon, user and executable exemptions of the policy. The skip list of
 * the policy and the network namespace do not apply, because the connection
 * passes in each case. A connect to 0.0.0.0 or :: reaches the local host and
 * is recorded, because the built-in skip list does not hold these addresses
 * and that list also controls enforcement. */
static __always_inline void record_unrouted(struct cfg *c, struct event *e)
{
	identify(c, e);
	if (e->tgid == c->daemon_tgid || !subject_uid(c, e))
		return;

	fill_exe(e);
	struct exe_key ek = { .dev = e->exe_dev, .ino = e->exe_ino };
	if (bpf_map_lookup_elem(&exempt_exe, &ek))
		return;

	struct unrouted_key k = { .exe_dev = e->exe_dev, .exe_ino = e->exe_ino, .family = e->family, .port = e->dport };
	__builtin_memcpy(k.addr, e->dst, sizeof(k.addr));

	__u64 now = bpf_ktime_get_ns();
	struct unrouted_val *v = bpf_map_lookup_elem(&unrouted_seen, &k);
	if (!v) {
		struct unrouted_val nv = { .count = 1, .first_ns = now, .last_ns = now };
		if (bpf_map_update_elem(&unrouted_seen, &k, &nv, BPF_NOEXIST) == 0) {
			finish(c, e, ACT_UNROUTED_RECORD);
			struct unrouted_event *r = bpf_ringbuf_reserve(&unrouted_events, sizeof(*r), 0);
			if (!r) {
				/* A key with no record would keep the destination
				 * silent, because nothing reads the map yet. Without
				 * the key, the next connect sends the record. The
				 * delete goes away when the daemon reads the map on a
				 * timer. That read reports a key with no record. */
				bpf_map_delete_elem(&unrouted_seen, &k);
				count(ACT_UNROUTED_DELAYED);
				return;
			}
			r->key = k;
			r->first_ns = now;
			r->tgid = e->tgid;
			r->uid = e->uid;
			__builtin_memcpy(r->comm, e->comm, sizeof(r->comm));
			bpf_ringbuf_submit(r, 0);
			return;
		}
		/* Another CPU added the key between the lookup and the update. */
		v = bpf_map_lookup_elem(&unrouted_seen, &k);
		if (!v)
			return;
	}
	__sync_fetch_and_add(&v->count, 1);
	v->last_ns = now;
}

/* is_proxy4 and is_proxy6 match the proxy's address, and any loopback
 * address, because a proxy bound to every interface is reached by
 * 127.0.0.1 as well. A loopback port nobody listens on is refused by the
 * kernel, and the record of it is evicted unread. */
static __always_inline int is_proxy4(const struct cfg *c, __u32 addr)
{
	return addr == c->proxy_ip4 || (addr & bpf_htonl(0xff000000)) == bpf_htonl(0x7f000000);
}

static __always_inline int is_proxy6(const struct cfg *c, const __u32 ip6[4])
{
	if ((c->flags & CFG_HAS_PROXY6) && ip6[0] == c->proxy_ip6[0] && ip6[1] == c->proxy_ip6[1] &&
	    ip6[2] == c->proxy_ip6[2] && ip6[3] == c->proxy_ip6[3])
		return 1;
	return ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == bpf_htonl(1);
}

/* handle4 covers an IPv4 socket and an IPv4-mapped destination on an IPv6
 * socket. The caller passes the address words to rewrite. */
static __always_inline int handle4(struct bpf_sock_addr *ctx, __u32 *addr_word, __u32 addr)
{
	struct event e = {};
	e.family = AF_INET;
	e.proto = ctx->protocol;
	__builtin_memcpy(e.dst, &addr, 4);

	struct cfg *c = get_cfg();
	if (!c || !c->proxy_port)
		return 1;
	if (is_proxy4(c, addr) && ctx->user_port == c->proxy_port && record_client(ctx, c, &e, AF_INET, &addr, 4))
		return 1;
	if (!enforced_port(ctx, &e)) {
		if (unrouted_on && ctx->protocol == IPPROTO_TCP && !in_skip4_builtin(addr))
			record_unrouted(c, &e);
		return 1;
	}
	if (!decide(ctx, c, &e, in_skip4(addr)))
		return 1;

	if (ctx->protocol == IPPROTO_UDP) {
		if (!(c->flags & CFG_DENY_UDP))
			return 1;
		finish(c, &e, ACT_DENY_UDP);
		return 0;
	}

	store_dst(ctx, &e, AF_INET, &addr, 4, 0);
	*addr_word = c->proxy_ip4;
	ctx->user_port = c->proxy_port;
	finish(c, &e, ACT_REDIRECT);
	return 1;
}

static __always_inline int handle6(struct bpf_sock_addr *ctx)
{
	__u32 ip6[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
	if (is_mapped_v4(ip6))
		return handle4(ctx, &ctx->user_ip6[3], ip6[3]);

	struct event e = {};
	e.family = AF_INET6;
	e.proto = ctx->protocol;
	__builtin_memcpy(e.dst, ip6, 16);

	struct cfg *c = get_cfg();
	if (!c || !c->proxy_port)
		return 1;
	if (is_proxy6(c, ip6) && ctx->user_port == c->proxy_port && record_client(ctx, c, &e, AF_INET6, ip6, 16))
		return 1;
	if (!enforced_port(ctx, &e)) {
		if (unrouted_on && ctx->protocol == IPPROTO_TCP && !in_skip6_builtin(ip6))
			record_unrouted(c, &e);
		return 1;
	}
	if (!decide(ctx, c, &e, in_skip6(ip6)))
		return 1;

	if (ctx->protocol == IPPROTO_UDP) {
		if (!(c->flags & CFG_DENY_UDP))
			return 1;
		finish(c, &e, ACT_DENY_UDP);
		return 0;
	}

	/* Without an IPv6 listener the client gets EPERM and falls back to IPv4. */
	if (!(c->flags & CFG_HAS_PROXY6)) {
		finish(c, &e, ACT_DENY_IPV6);
		return 0;
	}

	store_dst(ctx, &e, AF_INET6, ip6, 16, 0);
	ctx->user_ip6[0] = c->proxy_ip6[0];
	ctx->user_ip6[1] = c->proxy_ip6[1];
	ctx->user_ip6[2] = c->proxy_ip6[2];
	ctx->user_ip6[3] = c->proxy_ip6[3];
	ctx->user_port = c->proxy_port;
	finish(c, &e, ACT_REDIRECT);
	return 1;
}

SEC("cgroup/connect4")
int pmg_connect4(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET)
		return 1;
	if (ctx->protocol != IPPROTO_TCP && ctx->protocol != IPPROTO_UDP)
		return 1;
	return handle4(ctx, &ctx->user_ip4, ctx->user_ip4);
}

SEC("cgroup/connect6")
int pmg_connect6(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET6)
		return 1;
	if (ctx->protocol != IPPROTO_TCP && ctx->protocol != IPPROTO_UDP)
		return 1;
	return handle6(ctx);
}

/* sendmsg on an unconnected UDP socket never calls connect, so the QUIC
 * guard needs these two hooks too. handle4 and handle6 only deny for UDP. */
SEC("cgroup/sendmsg4")
int pmg_sendmsg4(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET || ctx->protocol != IPPROTO_UDP)
		return 1;
	return handle4(ctx, &ctx->user_ip4, ctx->user_ip4);
}

SEC("cgroup/sendmsg6")
int pmg_sendmsg6(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET6 || ctx->protocol != IPPROTO_UDP)
		return 1;
	return handle6(ctx);
}

/* The kernel assigns the source port after connect4/6 ran. This hook copies
 * the stored destination into the map the proxy reads. */
SEC("sockops")
int pmg_sockops(struct bpf_sock_ops *skops)
{
	if (skops->op != BPF_SOCK_OPS_TCP_CONNECT_CB)
		return 1;
	struct bpf_sock *sk = skops->sk;
	if (!sk)
		return 1;

	struct dst *d = bpf_sk_storage_get(&orig_dst_sk, sk, 0, 0);
	if (!d)
		return 1;

	struct dst_key k = { .family = d->family, .sport = skops->local_port };
	/* Each context field is read at a fixed offset. The verifier refuses a
	 * computed one. An IPv4-mapped destination on an IPv6 socket has a
	 * mapped source, in the last word. */
	__u32 a4 = skops->local_ip4;
	__u32 a6[4] = { skops->local_ip6[0], skops->local_ip6[1], skops->local_ip6[2], skops->local_ip6[3] };
	if (d->family == AF_INET6)
		__builtin_memcpy(k.saddr, a6, 16);
	else if (skops->family == AF_INET)
		__builtin_memcpy(k.saddr, &a4, 4);
	else
		__builtin_memcpy(k.saddr, &a6[3], 4);
	bpf_map_update_elem(&orig_dst, &k, d, BPF_ANY);
	return 1;
}

/* Every exec reports the (dev, inode) of the new image once, so the daemon
 * can match a binary that appeared after it started against the exempt
 * globs. The daemon never reads /proc for this. */
SEC("tp_btf/sched_process_exec")
int pmg_exec(__u64 *ctx)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	struct file *f = bprm->file;
	if (!f)
		return 0;
	struct inode *in = f->f_inode;
	if (!in)
		return 0;

	struct exe_key k = { .dev = in->i_sb->s_dev, .ino = in->i_ino };
	__u8 one = 1;
	if (bpf_map_update_elem(&seen_exe, &k, &one, BPF_NOEXIST) != 0)
		return 0;

	/* A full ring buffer must not mark the inode as reported, or the daemon
	 * never hears about it. The next exec of the same file reports it. */
	struct exec_event *ev = bpf_ringbuf_reserve(&exec_events, sizeof(*ev), 0);
	if (!ev) {
		bpf_map_delete_elem(&seen_exe, &k);
		return 0;
	}
	struct cfg *c = get_cfg();
	ev->dev = k.dev;
	ev->ino = k.ino;
	ev->tgid = c ? tgid_in_ns(c->pidns_inum) : 0;
	ev->_pad = 0;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
