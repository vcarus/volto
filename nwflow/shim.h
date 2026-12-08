/* shim.h: one UDP nw_connection behind plain C entry points, and a batched send on a UDP socket.
 * No blocks cross this boundary: a caller passes function pointers and a
 * context pointer. Every callback runs on the shim's private serial queue. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/uio.h>

typedef struct nwshim nwshim;

enum nwshim_event {
    NWSHIM_READY = 1,
    NWSHIM_WAITING = 2,
    NWSHIM_FAILED = 3,
    NWSHIM_VIABLE = 4,
    NWSHIM_NOT_VIABLE = 5,
    NWSHIM_RECV_ERROR = 6,
    NWSHIM_BETTER_PATH = 7,
    NWSHIM_NO_BETTER_PATH = 8,
};

/* The path of a ready flow. Both strings are NUL-terminated, and empty when
 * the path does not report them. */
struct nwshim_path {
    char interface[32];
    char local_ip[64];
    uint16_t local_port;
    uint32_t max_datagram;
};

struct nwshim_callbacks {
    void *ctx;
    /* One datagram. The pointer is valid only during the call. */
    void (*recv)(void *ctx, const uint8_t *data, size_t len);
    /* Once after a run of recv calls that the queue had ready. */
    void (*recv_end)(void *ctx);
    /* err_domain and err_code are 0 when there is no error. path is set for
     * NWSHIM_READY and NULL otherwise. Returns nonzero to ask for a drain. */
    int (*event)(void *ctx, int event, int err_domain, int err_code, const struct nwshim_path *path);
    /* Asked for by nwshim_drain_soon. Calls nwshim_send for each datagram;
     * all of them go in one nw_connection_batch. */
    void (*drain)(void *ctx, nwshim *s);
    /* The count datagrams of one drain have completed, with the error of the
     * last one. Returns nonzero to ask for another drain. */
    int (*sent)(void *ctx, size_t count, int err_domain, int err_code);
    /* Once, when the shim is freed. No callback follows it. */
    void (*release)(void *ctx);
};

/* Opens one UDP flow to remote_ip:remote_port with recv_outstanding receives
 * kept posted; its state arrives as events. A receive that fails is posted
 * again only after a datagram arrives, and no event follows NWSHIM_FAILED. An
 * interface other than 0 holds the flow to that interface's type. With 0, a
 * flow to an address that is not loopback is kept off the loopback interface.
 * The callbacks are copied. Returns NULL and makes no callback on failure, with
 * errno EINVAL for a bad argument or a refused endpoint, ENXIO when the
 * interface does not exist, ENOTSUP when its type is none the framework can
 * require, EIO when the framework refuses the connection, and ENOMEM when
 * memory runs out. */
nwshim *nwshim_open(const char *remote_ip, uint16_t remote_port, unsigned interface,
                    unsigned recv_outstanding, const struct nwshim_callbacks *cb);

/* Queues one drain callback on the shim's queue and returns. Any thread. */
void nwshim_drain_soon(nwshim *s);

/* Sends one datagram; the bytes are copied. Only inside the drain callback. */
void nwshim_send(nwshim *s, const uint8_t *buf, size_t len);

/* Cancels the flow and gives up the caller's hold on the shim, which must not
 * be used after. Any thread, a callback included; it does not wait. No
 * callback starts once the shim's queue sees the close, and one already
 * running may still finish. The shim is freed, and release called, once the
 * framework holds no block that can run on its queue. */
void nwshim_close(nwshim *s);

/* Nonzero when nwshim_sendmsg_x can be called: the system has sendmsg_x, and no call has failed
 * with an error that says it does not work here. Any thread. */
int nwshim_sendmsg_x_usable(void);

/* Sends count datagrams on the connected UDP socket fd with one sendmsg_x. Datagram i is
 * iov[2 * i] followed by iov[2 * i + 1]. Returns the number of datagrams the kernel took, at most
 * 64, or -1 with errno. ENOSYS when nwshim_sendmsg_x_usable says no. An ENOSYS, ENOTSUP,
 * EOPNOTSUPP or EINVAL from the kernel makes nwshim_sendmsg_x_usable say no from then on. Any
 * thread. */
ssize_t nwshim_sendmsg_x(int fd, const struct iovec *iov, unsigned count);
