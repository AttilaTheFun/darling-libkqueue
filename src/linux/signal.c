/*
 * Copyright (c) 2009 Mark Heily <mark@heily.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "private.h"
#include <fcntl.h>
#include <sched.h>

#if HAVE_SYS_SIGNALFD_H
# include <sys/signalfd.h>
#else
#define signalfd(a,b,c) syscall(SYS_signalfd, (a), (b), (c))
#define SFD_NONBLOCK 04000
struct signalfd_siginfo
{
  uint32_t ssi_signo;
  int32_t ssi_errno;
  int32_t ssi_code;
  uint32_t ssi_pid;
  uint32_t ssi_uid;
  int32_t ssi_fd;
  uint32_t ssi_tid;
  uint32_t ssi_band;
  uint32_t ssi_overrun;
  uint32_t ssi_trapno;
  int32_t ssi_status;
  int32_t ssi_int;
  uint64_t ssi_ptr;
  uint64_t ssi_utime;
  uint64_t ssi_stime;
  uint64_t ssi_addr;
  uint8_t __pad[48];
};
#endif

/*
 * Darling: signals are counted by a tap in libsystem_kernel's signal handler
 * (__darling_sigexc_add_tap), which sees every signal the process receives
 * whatever its disposition, as XNU's kqueue does. Each knote gets an eventfd
 * that the tap adds 1 to per signal: data is the real count. The signalfd path
 * below (block the signal on the registering thread, read it from a signalfd)
 * missed every process-directed signal Linux delivered to another thread, and
 * reported 1 for any number; it stays for when there is no tap.
 *
 * SIGCHLD has a handler there only once it is asked for (__darling_sigexc_tap_child),
 * and a program may well have it blocked on every thread, where XNU's kqueue
 * still sees it: its knotes have a signalfd too, for a signal that stays pending.
 */
extern int __darling_sigexc_add_tap(void (*tap)(int)) __attribute__((weak_import));
extern void __darling_sigexc_tap_child(void) __attribute__((weak_import));
extern int __darling_sigexc_child_has_handler(void) __attribute__((weak_import));
#define DARWIN_SIGCHLD 20
static int signalfd_add(int epfd, int sigfd, void *ptr);

#define SIGTAP_MAX 128
static struct {
    volatile int sig;  /* 0: free */
    volatile int fd;
    volatile int pending_fd;  /* SIGCHLD: its signalfd, or -1 */
} sigtap[SIGTAP_MAX];
static volatile int sigtap_inflight;
static volatile int sigtap_ok = -1;

/* tells the knotes of a signal, but for the one in a slot (-1: none) */
static void
sigtap_tell(int sig, int but)
{
    __sync_fetch_and_add(&sigtap_inflight, 1);
    for (int i = 0; i < SIGTAP_MAX; i++) {
        if (i != but && sigtap[i].sig == sig) {
            int fd = sigtap[i].fd;
            uint64_t one = 1;
            if (fd >= 0 && write(fd, &one, sizeof(one)) < 0) {}
        }
    }
    __sync_fetch_and_sub(&sigtap_inflight, 1);
}

static void
sigtap_fire(int sig)
{
    sigtap_tell(sig, -1);
}

static int
sigtap_available(void)
{
    if (sigtap_ok < 0)
        sigtap_ok = (__darling_sigexc_add_tap != NULL && __darling_sigexc_add_tap(sigtap_fire) == 0) ? 1 : 0;
    return sigtap_ok;
}

/* in a fork's child: it has none of its parent's knotes, and the numbers of their descriptors will be other files' */
void
sigtap_atfork(void)
{
    sigtap_inflight = 0;
    for (int i = 0; i < SIGTAP_MAX; i++)
        sigtap[i].sig = 0;
}

static int
sigtap_slot(int fd)
{
    for (int i = 0; i < SIGTAP_MAX; i++)
        if (sigtap[i].sig != 0 && sigtap[i].fd == fd)
            return i;
    return -1;
}

/* a signalfd in the epoll set beside the eventfd, for SIGCHLD where no thread takes it */
static int
sigtap_watch_pending(int epfd, void *ptr)
{
    struct epoll_event ev;
    sigset_t sigmask;

    sigemptyset(&sigmask);
    sigaddset(&sigmask, DARWIN_SIGCHLD);
    int fd = signalfd(-1, &sigmask, SFD_NONBLOCK);
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLET;  /* once for each signal: a thread may be about to take it */
    ev.data.ptr = ptr;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        (void) __close_for_kqueue(fd);
        return -1;
    }
    return fd;
}

/* a pending SIGCHLD, unless a handler of the program's is still going to run for it: 1 or 0 */
static int
sigtap_take_pending(int slot)
{
    struct signalfd_siginfo sig;
    sigset_t blocked;

    if (sigtap[slot].pending_fd < 0)
        return 0;
    if (__darling_sigexc_child_has_handler()
            && (sigprocmask(SIG_BLOCK, NULL, &blocked) != 0 || !sigismember(&blocked, DARWIN_SIGCHLD)))
        return 0;
    if (read(sigtap[slot].pending_fd, &sig, sizeof(sig)) != sizeof(sig))
        return 0;
    sigtap_tell(DARWIN_SIGCHLD, slot);  /* (it is gone for the others, who hear of it this way) */
    return 1;
}

/* an eventfd in the epoll set, counted by the tap; -1 when not possible */
static int
sigtap_create(int epfd, void *ptr, int signum)
{
    if (!sigtap_available() || (signum == DARWIN_SIGCHLD && __darling_sigexc_tap_child == NULL))
        return -1;
    int fd = eventfd(0, 0);
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    for (int i = 0; i < SIGTAP_MAX; i++) {
        if (__sync_bool_compare_and_swap(&sigtap[i].sig, 0, -1)) {  /* claimed, not yet live */
            sigtap[i].fd = fd;
            sigtap[i].pending_fd = -1;
            if (signalfd_add(epfd, fd, ptr) < 0) {
                sigtap[i].fd = -1;
                sigtap[i].sig = 0;
                break;
            }
            __sync_synchronize();
            sigtap[i].sig = signum;
            if (signum == DARWIN_SIGCHLD) {
                sigtap[i].pending_fd = sigtap_watch_pending(epfd, ptr);
                (void) sigtap_take_pending(i);  /* (from before the knote) */
                __darling_sigexc_tap_child();
            }
            return fd;
        }
    }
    (void) __close_for_kqueue(fd);
    return -1;
}

static void
sigtap_release(int slot)
{
    sigtap[slot].sig = -1;  /* no new writes */
    __sync_synchronize();
    while (sigtap_inflight != 0)
        sched_yield();      /* a tap on another thread may still hold the fd */
    sigtap[slot].fd = -1;
    if (sigtap[slot].pending_fd >= 0)
        (void) __close_for_kqueue(sigtap[slot].pending_fd);  /* (and out of the epoll set) */
    sigtap[slot].pending_fd = -1;
    __sync_synchronize();
    sigtap[slot].sig = 0;
}

static void
signalfd_reset(int sigfd)
{
    struct signalfd_siginfo sig;
    ssize_t n;

    /* Discard any pending signal */
    n = read(sigfd, &sig, sizeof(sig));
    if (n < 0 || n != sizeof(sig)) {
        if (errno == EWOULDBLOCK)
            return;
        //FIXME: eintr?
        dbg_perror("read(2) from signalfd");
        abort();
    }
}

static int
signalfd_add(int epfd, int sigfd, void *ptr)
{
    struct epoll_event ev;
    int rv;

    /* Add the signalfd to the kqueue's epoll descriptor set */
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = ptr;
    rv = epoll_ctl(epfd, EPOLL_CTL_ADD, sigfd, &ev);
    if (rv < 0) {
        dbg_perror("epoll_ctl(2)");
        return (-1);
    }

    return (0);
}

static int
signalfd_create(int epfd, void *ptr, int signum)
{
    static int flags = SFD_NONBLOCK;
    sigset_t sigmask;
    int sigfd;

    /* Create a signalfd */
    sigemptyset(&sigmask);
    sigaddset(&sigmask, signum);
    sigfd = signalfd(-1, &sigmask, flags);

    /* WORKAROUND: Flags are broken on kernels older than Linux 2.6.27 */
    if (sigfd < 0 && errno == EINVAL && flags != 0) {
        flags = 0;
        sigfd = signalfd(-1, &sigmask, flags);
    }
    if (sigfd < 0) {
        dbg_perror("signalfd(2)");
        goto errout;
    }
    fcntl(sigfd, F_SETFD, FD_CLOEXEC);

    /* Block the signal handler from being invoked */
    if (sigprocmask(SIG_BLOCK, &sigmask, NULL) < 0) {
        dbg_perror("sigprocmask(2)");
        goto errout;
    }

    signalfd_reset(sigfd);

    if (signalfd_add(epfd, sigfd, ptr) < 0)
        goto errout;

    dbg_printf("added sigfd %d to epfd %d (signum=%d)", sigfd, epfd, signum);

    return (sigfd);

errout:
    (void) __close_for_kqueue(sigfd);
    return (-1);
}

int
evfilt_signal_copyout(struct kevent64_s *dst, struct knote *src, void *x UNUSED)
{
    int sigfd;

    sigfd = src->kdata.kn_signalfd;

    int slot = sigfd >= 0 ? sigtap_slot(sigfd) : -1;
    if (slot >= 0) {
        uint64_t n = 0;
        if ((read(sigfd, &n, sizeof(n)) != sizeof(n) || n == 0) && (n = sigtap_take_pending(slot)) == 0) {
            dst->filter = EVFILT_DROP;  /* consumed by another thread's copyout: no event */
            return (0);
        }
        kevent_int_to_64(&src->kev, dst);
        dst->data = (int64_t) n;
        return (0);
    }

    signalfd_reset(sigfd);

    kevent_int_to_64(&src->kev, dst);
    /* NOTE: dst->data should be the number of times the signal occurred,
       but that information is not available.
     */
    dst->data = 1;  

    return (0);
}

int
evfilt_signal_knote_create(struct filter *filt, struct knote *kn)
{
    int fd;

    fd = sigtap_create(filter_epfd(filt), kn, kn->kev.ident);
    if (fd < 0)
        fd = signalfd_create(filter_epfd(filt), kn, kn->kev.ident);
    if (fd > 0) {
        kn->kev.flags |= EV_CLEAR;
        kn->kdata.kn_signalfd = fd;
        return (0);
    } else {
        kn->kdata.kn_signalfd = -1;
        return (-1);
    }
}

int
evfilt_signal_knote_modify(struct filter *filt UNUSED, 
        struct knote *kn UNUSED, 
        const struct kevent64_s *kev UNUSED)
{
    /* Nothing to do since the signal number does not change. */

    return (0);
}

int
evfilt_signal_knote_delete(struct filter *filt, struct knote *kn)
{
    const int sigfd = kn->kdata.kn_signalfd;

    /* Needed so that delete() can be called after disable() */
    if (kn->kdata.kn_signalfd == -1)
        return (0);

    if (epoll_ctl(filter_epfd(filt), EPOLL_CTL_DEL, sigfd, NULL) < 0) {
        dbg_perror("epoll_ctl(2)");
        return (-1);
    }

    int slot = sigtap_slot(sigfd);
    if (slot >= 0)
        sigtap_release(slot);

    if (__close_for_kqueue(sigfd) < 0) {
        dbg_perror("close(2)");
        return (-1);
    }

    /* NOTE: This does not call sigprocmask(3) to unblock the signal. */
    kn->kdata.kn_signalfd = -1;

    return (0);
}

int
evfilt_signal_knote_enable(struct filter *filt, struct knote *kn)
{
    dbg_printf("enabling ident %u", (unsigned int) kn->kev.ident);
    return evfilt_signal_knote_create(filt, kn);
}

int
evfilt_signal_knote_disable(struct filter *filt, struct knote *kn)
{
    dbg_printf("disabling ident %u", (unsigned int) kn->kev.ident);
    return evfilt_signal_knote_delete(filt, kn);
}


const struct filter evfilt_signal = {
    EVFILT_SIGNAL,
    NULL,
    NULL,
    evfilt_signal_copyout,
    evfilt_signal_knote_create,
    evfilt_signal_knote_modify,
    evfilt_signal_knote_delete,
    evfilt_signal_knote_enable,
    evfilt_signal_knote_disable,         
};
