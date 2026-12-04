/* shim.c: one UDP nw_connection behind plain C entry points.
 * Public Network.framework and libdispatch API only.
 *
 * Lifetime: the shim is the context of its queue, and the queue's finalizer
 * frees it. Every block that can still run on the queue holds the queue: the
 * connection holds it from nw_connection_set_queue until the connection is
 * freed, and each dispatch_async_f holds it until its function has run. The
 * shim's own hold ends in nwshim_close, and its hold on the connection ends
 * at the cancelled state. So the finalizer runs only when no block of this
 * flow can run any more, however many receives the framework never returns. */
#include "shim.h"

#include <Block.h>
#include <Network/Network.h>
#include <dispatch/dispatch.h>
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

/* conn, q, cb, want_posted and recv_block are set in nwshim_open and never
 * change, so any thread may read them. closing is written by nwshim_close on
 * any thread. Every other field is read and written on q only. */
struct nwshim {
    nw_connection_t conn;
    dispatch_queue_t q;
    struct nwshim_callbacks cb;
    nw_connection_receive_completion_t recv_block; /* one heap block for every receive */
    unsigned want_posted;
    unsigned posted;          /* receives outstanding */
    int recv_end_pending;
    int failed;               /* the connection reached its failed state */
    /* Set by nwshim_close. No callback starts once q sees it; one already past
     * its check may still call cb, which is sound because ctx lives until
     * release, and release runs after every block. Relaxed is enough: closing
     * guards no other memory, and a late read only lets one more callback into
     * a ctx that is still alive. */
    atomic_int closing;
    dispatch_data_t held;     /* the newest datagram of the running drain */
    size_t drained;           /* datagrams the running drain has sent */
};

static int err_domain(nw_error_t e) { return e ? (int)nw_error_get_error_domain(e) : 0; }
static int err_code(nw_error_t e) { return e ? nw_error_get_error_code(e) : 0; }
static int closing(nwshim *s) { return atomic_load_explicit(&s->closing, memory_order_relaxed); }

/* Reports one event, and drains soon if the caller asks for it. */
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

/* Posts receives up to want_posted, unless the connection failed or is
 * closing: a receive posted then completes at once with an error. */
static void post_receives(nwshim *s) {
    if (closing(s) || s->failed || s->posted >= s->want_posted) return;
    nw_connection_batch(s->conn, ^{
        while (s->posted < s->want_posted) {
            s->posted++;
            nw_connection_receive_message(s->conn, s->recv_block);
        }
    });
}

/* A receive that ends in an error is not posted again until a datagram
 * arrives, so receives that fail in a row stop after want_posted of them. On
 * a failed connection every receive fails at once, and reposting it made a
 * loop that only the close ended. */
static void on_receive(nwshim *s, dispatch_data_t content, nw_error_t error) {
    s->posted--;
    if (closing(s) || s->failed) return;
    if (content) {
        /* A datagram arrives as one region; the map flattens it only if not. */
        const void *data;
        size_t len;
        dispatch_data_t map = dispatch_data_create_map(content, &data, &len);
        s->cb.recv(s->cb.ctx, data, len);
        dispatch_release(map);
        if (!s->recv_end_pending) {
            s->recv_end_pending = 1;
            dispatch_async_f(s->q, s, recv_end_tramp);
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

/* Requires the type of the interface numbered `index` for the flow. The
 * framework has no public call that makes an nw_interface_t from an index
 * without a path update, so the flow requires the type instead. Returns 0 with
 * errno set when there is no such interface (ENXIO) or its type is none the
 * framework can require (ENOTSUP). */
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

nwshim *nwshim_open(const char *remote_ip, uint16_t remote_port, unsigned interface,
                    unsigned recv_outstanding, const struct nwshim_callbacks *cb) {
    if (!remote_ip || !cb || recv_outstanding == 0) {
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
    nw_parameters_set_prefer_no_proxy(params, true);
    if (interface && !require_interface_type(params, interface)) {
        nw_release(params);
        nw_release(remote);
        return NULL;
    }
    nw_protocol_stack_t stack = nw_parameters_copy_default_protocol_stack(params);
    nw_protocol_options_t ip = nw_protocol_stack_copy_internet_protocol(stack);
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
    dispatch_set_context(s->q, s);
    dispatch_set_finalizer_f(s->q, finalize);
    nw_connection_set_queue(s->conn, s->q);

    s->recv_block = Block_copy(^(dispatch_data_t content, nw_content_context_t ctx, bool complete, nw_error_t error) {
        (void)ctx;
        (void)complete;
        on_receive(s, content, error);
    });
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
    /* Every datagram but the last of a drain goes without a completion. The
     * flow sends only once it is ready and has one remote address, so the
     * replay across connection attempts that this marker allows cannot occur. */
    if (s->held) {
        nw_connection_send(s->conn, s->held, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true,
                           NW_CONNECTION_SEND_IDEMPOTENT_CONTENT);
        dispatch_release(s->held);
    }
    s->held = d;
    s->drained++;
}

/* Sends the last datagram of a drain with the one completion, which reports
 * the whole drain. */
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
