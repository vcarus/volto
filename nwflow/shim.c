/* shim.c: one UDP nw_connection behind plain C entry points, and a batched send on a UDP socket.
 * Public Network.framework and libdispatch API only, except sendmsg_x at the end of the file,
 * which Apple does not document and which is looked up when first used.
 *
 * Lifetime: the shim is the context of its queue, and the queue's finalizer frees it. Every block
 * that can still run on the queue holds the queue: the connection holds it from
 * nw_connection_set_queue until the connection is freed, and each dispatch_async_f holds it until
 * its function has run. The shim's own hold ends in nwshim_close, and its hold on the connection
 * ends at the cancelled state. So the finalizer runs only when no block of this flow can run any
 * more, however many receives the framework never returns. */
#include "shim.h"

#include <Block.h>
#include <Network/Network.h>
#include <TargetConditionals.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <net/if.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <unistd.h>

/* conn, q, cb, want_posted and recv_block are set in nwshim_open and never change, so any thread
 * may read them. closing is written by nwshim_close on any thread. Every other field is read and
 * written on q only. */
struct nwshim {
    nw_connection_t conn;
    dispatch_queue_t q;
    struct nwshim_callbacks cb;
    nw_connection_receive_completion_t recv_block; /* one heap block for every receive */
    unsigned want_posted;
    unsigned posted;          /* receives outstanding */
    int recv_end_pending;
    int failed;               /* the connection reached its failed state */
    /* Set by nwshim_close. No callback starts once q sees it; one already past its check may still
     * call cb, which is sound because ctx lives until release, and release runs after every block.
     * Relaxed is enough: closing guards no other memory, and a late read only lets one more
     * callback into a ctx that is still alive. */
    atomic_int closing;
    dispatch_data_t held;     /* the newest datagram of the running drain */
    size_t drained;           /* datagrams the running drain has sent */
};

static int err_domain(nw_error_t e) { return e ? (int)nw_error_get_error_domain(e) : 0; }
static int err_code(nw_error_t e) { return e ? nw_error_get_error_code(e) : 0; }
static int closing(nwshim *s) { return atomic_load_explicit(&s->closing, memory_order_relaxed); }

static void report(nwshim *s, int event, nw_error_t error, const struct nwshim_path *path) {
    if (s->cb.event(s->cb.ctx, event, err_domain(error), err_code(error), path)) nwshim_drain_soon(s);
}

static void finalize(void *p) {
    nwshim *s = p;
    Block_release(s->recv_block);
    s->cb.release(s->cb.ctx);
    free(s);
}

static void recv_end_tramp(void *p) {
    nwshim *s = p;
    s->recv_end_pending = 0;
    if (!closing(s)) s->cb.recv_end(s->cb.ctx);
}

/* Posts receives up to want_posted, unless the connection failed or is closing: a receive posted
 * then completes at once with an error. */
static void post_receives(nwshim *s) {
    if (closing(s) || s->failed || s->posted >= s->want_posted) return;
    nw_connection_batch(s->conn, ^{
        while (s->posted < s->want_posted) {
            s->posted++;
            nw_connection_receive_message(s->conn, s->recv_block);
        }
    });
}

/* A receive that ends in an error is not posted again until a datagram arrives, so receives that
 * fail in a row stop after want_posted of them. On a failed connection every receive fails at once,
 * and reposting it made a loop that only the close ended. */
static void on_receive(nwshim *s, dispatch_data_t content, nw_error_t error) {
    if (s->posted > 0) s->posted--;
    if (closing(s) || s->failed) return;
    if (content) {
        /* A datagram arrives as one region; the map flattens it only if not. */
        const void *data = NULL;
        size_t len = 0;
        dispatch_data_t map = dispatch_data_create_map(content, &data, &len);
        if (map) {
            s->cb.recv(s->cb.ctx, data, len);
            dispatch_release(map);
            if (!s->recv_end_pending) {
                s->recv_end_pending = 1;
                dispatch_async_f(s->q, s, recv_end_tramp);
            }
        }
    }
    if (error)
        report(s, NWSHIM_RECV_ERROR, error, NULL);
    else
        post_receives(s);
}

static void ready_path(nwshim *s, struct nwshim_path *out) {
    memset(out, 0, sizeof *out);
    out->max_datagram = nw_connection_get_maximum_datagram_size(s->conn);
    nw_path_t path = nw_connection_copy_current_path(s->conn);
    if (!path) return;
    nw_path_enumerate_interfaces(path, ^bool(nw_interface_t itf) {
        snprintf(out->interface, sizeof out->interface, "%s", nw_interface_get_name(itf));
        return false; /* the first is the one in use */
    });
    nw_endpoint_t local = nw_path_copy_effective_local_endpoint(path);
    if (local) {
        char *ip = nw_endpoint_copy_address_string(local);
        if (ip) snprintf(out->local_ip, sizeof out->local_ip, "%s", ip);
        free(ip);
        out->local_port = nw_endpoint_get_port(local);
        nw_release(local);
    }
    nw_release(path);
}

static void on_state(nwshim *s, nw_connection_state_t state, nw_error_t error) {
    if (state == nw_connection_state_cancelled) {
        nw_release(s->conn);
        return;
    }
    if (closing(s)) return;
    switch (state) {
    case nw_connection_state_ready: {
        struct nwshim_path path;
        ready_path(s, &path);
        report(s, NWSHIM_READY, NULL, &path);
        post_receives(s);
        break;
    }
    case nw_connection_state_waiting:
        report(s, NWSHIM_WAITING, error, NULL);
        break;
    case nw_connection_state_failed:
        s->failed = 1;
        report(s, NWSHIM_FAILED, error, NULL);
        break;
    default:
        break;
    }
}

static void on_flag(nwshim *s, int event) {
    if (!closing(s) && !s->failed) report(s, event, NULL, NULL);
}

/* Requires the type of the interface numbered `index` for the flow. The framework has no public
 * call that makes an nw_interface_t from an index without a path update, so the flow requires the
 * type instead. Returns 0 with errno set when there is no such interface (ENXIO) or its type is
 * none the framework can require (ENOTSUP). */
static int require_interface_type(nw_parameters_t params, unsigned index) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    if (!if_indextoname(index, ifr.ifr_name)) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    int got = ioctl(fd, SIOCGIFFUNCTIONALTYPE, &ifr);
    int error = errno;
    close(fd);
    if (got < 0) {
        errno = error;
        return 0;
    }
    nw_interface_type_t type;
    switch (ifr.ifr_ifru.ifru_functional_type) {
    case IFRTYPE_FUNCTIONAL_WIFI_INFRA: type = nw_interface_type_wifi; break;
    case IFRTYPE_FUNCTIONAL_WIRED: type = nw_interface_type_wired; break;
    case IFRTYPE_FUNCTIONAL_CELLULAR: type = nw_interface_type_cellular; break;
    case IFRTYPE_FUNCTIONAL_LOOPBACK: type = nw_interface_type_loopback; break;
    default: errno = ENOTSUP; return 0;
    }
    nw_parameters_set_required_interface_type(params, type);
    return 1;
}

/* Whether ip is in 127.0.0.0/8, is ::1, or is an IPv4-mapped address in 127.0.0.0/8. A mapped
 * address reaches the IPv4 address it carries, so a mapped loopback address is reachable over the
 * loopback interface only, and a flow to it kept off that interface would wait for ever. */
static int is_loopback(const char *ip) {
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, ip, &v4) == 1) return (ntohl(v4.s_addr) >> 24) == 127;
    if (inet_pton(AF_INET6, ip, &v6) != 1) return 0;
    if (IN6_IS_ADDR_LOOPBACK(&v6)) return 1;
    return IN6_IS_ADDR_V4MAPPED(&v6) && v6.s6_addr[12] == 127;
}

nwshim *nwshim_open(const char *remote_ip, uint16_t remote_port, unsigned interface,
                    unsigned recv_outstanding, const struct nwshim_callbacks *cb) {
    if (!remote_ip || !cb || recv_outstanding == 0) {
        errno = EINVAL;
        return NULL;
    }
    if (!cb->recv || !cb->recv_end || !cb->event || !cb->drain || !cb->sent || !cb->release) {
        errno = EINVAL;
        return NULL;
    }
    char port[8];
    snprintf(port, sizeof port, "%u", (unsigned)remote_port);
    nw_endpoint_t remote = nw_endpoint_create_host(remote_ip, port);
    if (!remote) {
        errno = EINVAL;
        return NULL;
    }
    nw_parameters_t params = nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL,
                                                             NW_PARAMETERS_DEFAULT_CONFIGURATION);
    if (!params) {
        nw_release(remote);
        errno = ENOMEM;
        return NULL;
    }
    nw_parameters_set_prefer_no_proxy(params, true);
    if (interface && !require_interface_type(params, interface)) {
        int error = errno;
        nw_release(params);
        nw_release(remote);
        errno = error;
        return NULL;
    }
    /* With no network the framework puts a flow that requires no interface on the loopback
     * interface, reports it ready and viable, and never moves it off when the network returns.
     * Prohibiting loopback makes such a flow wait, and prohibiting `other` keeps non-loopback
     * server flows out of virtual tunnel (`utun`) interfaces. */
    if (!interface && !is_loopback(remote_ip)) {
        nw_parameters_prohibit_interface_type(params, nw_interface_type_loopback);
        nw_parameters_prohibit_interface_type(params, nw_interface_type_other);
    }
    nw_protocol_stack_t stack = nw_parameters_copy_default_protocol_stack(params);
    if (!stack) {
        nw_release(params);
        nw_release(remote);
        errno = ENOMEM;
        return NULL;
    }
    nw_protocol_options_t ip = nw_protocol_stack_copy_internet_protocol(stack);
    if (!ip) {
        nw_release(stack);
        nw_release(params);
        nw_release(remote);
        errno = ENOMEM;
        return NULL;
    }
    nw_ip_options_set_disable_fragmentation(ip, true);
    nw_release(ip);
    nw_release(stack);
    nw_connection_t conn = nw_connection_create(remote, params);
    nw_release(remote);
    nw_release(params);
    if (!conn) {
        errno = EIO;
        return NULL;
    }
    nwshim *s = calloc(1, sizeof *s);
    if (!s) {
        nw_release(conn);
        errno = ENOMEM;
        return NULL;
    }
    s->conn = conn;
    s->cb = *cb;
    s->want_posted = recv_outstanding;
    s->q = dispatch_queue_create("volto.nwflow", DISPATCH_QUEUE_SERIAL);
    if (!s->q) {
        nw_release(conn);
        free(s);
        errno = ENOMEM;
        return NULL;
    }
    /* Copy recv_block before attaching the queue finalizer so an OOM failure here releases s->q
     * without invoking finalize(s) and double-releasing cb.ctx. */
    s->recv_block = Block_copy(^(dispatch_data_t content, nw_content_context_t ctx, bool complete, nw_error_t error) {
        (void)ctx;
        (void)complete;
        on_receive(s, content, error);
    });
    if (!s->recv_block) {
        dispatch_release(s->q);
        nw_release(conn);
        free(s);
        errno = ENOMEM;
        return NULL;
    }
    dispatch_set_context(s->q, s);
    dispatch_set_finalizer_f(s->q, finalize);
    nw_connection_set_queue(s->conn, s->q);
    nw_connection_set_state_changed_handler(s->conn, ^(nw_connection_state_t state, nw_error_t error) {
        on_state(s, state, error);
    });
    nw_connection_set_viability_changed_handler(s->conn, ^(bool viable) {
        on_flag(s, viable ? NWSHIM_VIABLE : NWSHIM_NOT_VIABLE);
    });
    nw_connection_set_better_path_available_handler(s->conn, ^(bool better) {
        on_flag(s, better ? NWSHIM_BETTER_PATH : NWSHIM_NO_BETTER_PATH);
    });
    nw_connection_start(s->conn);
    return s;
}

static void on_sent(nwshim *s, size_t count, nw_error_t error) {
    if (!closing(s) && s->cb.sent(s->cb.ctx, count, err_domain(error), err_code(error))) nwshim_drain_soon(s);
}

void nwshim_send(nwshim *s, const uint8_t *buf, size_t len) {
    dispatch_data_t d = dispatch_data_create(buf, len, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    if (!d) return;
    /* Every datagram but the last of a drain goes without a completion. The flow sends only once it
     * is ready and has one remote address, so the replay across connection attempts that this
     * marker allows cannot occur. */
    if (s->held) {
        nw_connection_send(s->conn, s->held, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true,
                           NW_CONNECTION_SEND_IDEMPOTENT_CONTENT);
        dispatch_release(s->held);
    }
    s->held = d;
    s->drained++;
}

/* Sends the last datagram of a drain with the one completion, which reports the whole drain. */
static void send_last(nwshim *s) {
    if (!s->held) return;
    size_t count = s->drained;
    nw_connection_send(s->conn, s->held, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, ^(nw_error_t error) {
        on_sent(s, count, error);
    });
    dispatch_release(s->held);
    s->held = NULL;
    s->drained = 0;
}

static void drain_tramp(void *p) {
    nwshim *s = p;
    if (closing(s)) return;
    nw_connection_batch(s->conn, ^{
        s->cb.drain(s->cb.ctx, s);
        send_last(s);
    });
}

void nwshim_drain_soon(nwshim *s) { dispatch_async_f(s->q, s, drain_tramp); }

void nwshim_close(nwshim *s) {
    atomic_store_explicit(&s->closing, 1, memory_order_relaxed);
    nw_connection_cancel(s->conn);
    dispatch_release(s->q);
}

#if TARGET_OS_OSX
/* struct msghdr_x and sendmsg_x are declared in XNU's bsd/sys/socket_private.h, which the SDK does
 * not ship. This copy is from there. quinn-udp 0.5.16's src/unix.rs declares the same fields in the
 * same order. The header asks for msg_name, msg_namelen, msg_control, msg_controllen, msg_flags
 * and msg_datalen to be 0 on input. Probed on macOS only so iOS and tvOS binaries never look up
 * undocumented symbols. */
struct msghdr_x {
    void *msg_name;
    socklen_t msg_namelen;
    struct iovec *msg_iov;
    int msg_iovlen;
    void *msg_control;
    socklen_t msg_controllen;
    int msg_flags;
    size_t msg_datalen;
};

typedef ssize_t (*sendmsg_x_fn)(int s, const struct msghdr_x *msgp, u_int cnt, int flags);

/* Bounds the stack array of one call. A caller asking for more gets a short count. */
#define SENDMSG_X_MAX 64

static dispatch_once_t sendmsg_x_once;
static sendmsg_x_fn sendmsg_x_found;
/* Set when a call fails with an error that says it does not work here. Relaxed is enough: it
 * guards no other memory, and a late read lets one more call fail the same way. */
static atomic_int sendmsg_x_off;

static void sendmsg_x_resolve(void *unused) {
    (void)unused;
    /* Looked up, not linked: a direct link would stop the binary from loading on a system that
     * lacks the symbol. */
    sendmsg_x_found = (sendmsg_x_fn)dlsym(RTLD_DEFAULT, "sendmsg_x");
}

static sendmsg_x_fn sendmsg_x_usable(void) {
    dispatch_once_f(&sendmsg_x_once, NULL, sendmsg_x_resolve);
    return atomic_load_explicit(&sendmsg_x_off, memory_order_relaxed) ? NULL : sendmsg_x_found;
}

int nwshim_sendmsg_x_usable(void) { return sendmsg_x_usable() != NULL; }

ssize_t nwshim_sendmsg_x(int fd, const struct iovec *iov, unsigned count) {
    sendmsg_x_fn call = sendmsg_x_usable();
    if (!call) {
        errno = ENOSYS;
        return -1;
    }
    if (count == 0) return 0;
    if (!iov) {
        errno = EINVAL;
        return -1;
    }
    if (count > SENDMSG_X_MAX) count = SENDMSG_X_MAX;
    struct msghdr_x m[SENDMSG_X_MAX];
    memset(m, 0, count * sizeof m[0]);
    for (unsigned i = 0; i < count; i++) {
        /* The cast drops const. The kernel only reads the iovecs. */
        m[i].msg_iov = (struct iovec *)&iov[2 * i];
        m[i].msg_iovlen = 2;
    }
    ssize_t sent = call(fd, m, count, 0);
    /* ENOSYS: no such system call. ENOTSUP and EOPNOTSUPP: the protocol takes no list. EINVAL:
     * the kernel refuses a message of this form, since every input here is well formed. */
    int e = errno;
    if (sent < 0 && (e == ENOSYS || e == ENOTSUP || e == EOPNOTSUPP || e == EINVAL)) {
        atomic_store_explicit(&sendmsg_x_off, 1, memory_order_relaxed);
    }
    return sent;
}
#else
int nwshim_sendmsg_x_usable(void) { return 0; }

ssize_t nwshim_sendmsg_x(int fd, const struct iovec *iov, unsigned count) {
    (void)fd;
    (void)iov;
    (void)count;
    errno = ENOSYS;
    return -1;
}
#endif
