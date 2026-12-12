/*
 * EVFILT_EXCEPT, as XNU has it for a socket (filt_soread for kn_filter == EVFILT_EXCEPT): EV_EOF once the socket can
 * receive no more (the peer closed or reset it, or it failed), with the socket's error in fflags; NOTE_OOB, when asked
 * for, once out-of-band data is waiting. On Linux: epoll's EPOLLRDHUP/EPOLLHUP/EPOLLERR and EPOLLPRI.
 *
 * Without it the filter's lookup failed with ENOSYS (filter_lookup: no filter registered): SwiftNIO registers
 * EVFILT_EXCEPT with every socket's EVFILT_READ (its .reset and .readEOF), so every NIO channel under Darling failed
 * at its registration ("kevent(...): Function not implemented", errno 78), and with it every NIO server and client.
 *
 * Another descriptor (a pipe, a file) has no exceptional condition on Linux: the registration is taken, as XNU's
 * pipes take it, and never fires.
 *
 * Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby
 * granted, as libkqueue's other files (Copyright (c) 2009 Mark Heily).
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <darling/emulation/linux_premigration/ext/for-libkqueue.h>

#include "private.h"

#ifndef EVFILT_EXCEPT
#define EVFILT_EXCEPT (-15)
#endif
#ifndef NOTE_OOB
#define NOTE_OOB 0x00000002
#endif

/* epoll's events for the knote: out-of-band data when asked for, and the end of the stream always (EPOLLHUP and
 * EPOLLERR are reported without being asked) */
static uint32_t
except_events(const struct knote *kn)
{
    uint32_t events = 0;

    if (kn->kev.fflags & NOTE_OOB)
        events |= EPOLLPRI;
#if defined(HAVE_EPOLLRDHUP)
    events |= EPOLLRDHUP;
#endif
    if (kn->kev.flags & EV_ONESHOT || kn->kev.flags & EV_DISPATCH)
        events |= EPOLLONESHOT;
    if (kn->kev.flags & EV_CLEAR)
        events |= EPOLLET;
    return (events);
}

/* whether the knote is watched through epoll at all: a socket's is, any other descriptor's never fires */
static int
except_watched(const struct knote *kn)
{
    return (kn->kdata.kn_dupfd >= 0 && !(kn->kn_flags & KNFL_REGULAR_FILE) && kn->kn_flags & KNFL_EXCEPT_SOCKET);
}

int
evfilt_except_copyout(struct kevent64_s *dst, struct knote *src, void *ptr)
{
    struct epoll_event * const ev = (struct epoll_event *) ptr;
    const int eof = (ev->events & (EPOLLHUP | EPOLLERR)) != 0
#if defined(HAVE_EPOLLRDHUP)
        || (ev->events & EPOLLRDHUP) != 0
#endif
        ;

    /* As EVFILT_READ (read.c): Linux reports a stream socket that was never connected as hung up (TCP_CLOSE), and
     * XNU has no end of stream for it (not connected, nothing received, no error): that event is dropped, and the
     * knote parked edge-triggered so that it doesn't fire again until the socket changes. */
    if (eof && !(ev->events & (EPOLLPRI | EPOLLERR)) && !(src->kn_flags & KNFL_PASSIVE_SOCKET)) {
        struct socket_state_4libkqueue st;
        if (_socket_state_4libkqueue(src->kdata.kn_dupfd, &st) == 0
                && (((st.state & ~SOSTATE_EVCONNINFO) == 0 && st.error == 0)
                    || ((st.state & SOSTATE_ISCONNECTED) && !(st.state & (SOSTATE_ISDISCONNECTED | SOSTATE_CANTRCVMORE)) && st.error == 0))) {
            dst->filter = EVFILT_DROP;
            if (!(src->kn_flags & KNFL_HANGUP_PARKED)) {
                struct epoll_event rearm;
                memset(&rearm, 0, sizeof(rearm));
                rearm.events = (src->data.events & ~EPOLLONESHOT) | EPOLLET;
                rearm.data.ptr = src;
                (void) epoll_ctl(src->kn_epollfd, EPOLL_CTL_MOD, src->kdata.kn_dupfd, &rearm);
                src->kn_flags |= KNFL_HANGUP_PARKED;
            }
            return (0);
        }
    }
    if (src->kn_flags & KNFL_HANGUP_PARKED) {
        src->kn_flags &= ~KNFL_HANGUP_PARKED;
        if (!(src->data.events & EPOLLONESHOT)) {
            struct epoll_event own;
            memset(&own, 0, sizeof(own));
            own.events = src->data.events;
            own.data.ptr = src;
            (void) epoll_ctl(src->kn_epollfd, EPOLL_CTL_MOD, src->kdata.kn_dupfd, &own);
        }
    }

    kevent_int_to_64(&src->kev, dst);
    dst->fflags = 0;
    dst->data = 0;
    if ((ev->events & EPOLLPRI) && (src->kev.fflags & NOTE_OOB)) {
        dst->fflags |= NOTE_OOB;
        dst->data = 1;
    }
    if (eof) {
        dst->flags |= EV_EOF;
        dst->fflags |= linux_socket_eof_error(src, ev->events);
    }
    return (0);
}

int
evfilt_except_knote_create(struct filter *filt, struct knote *kn)
{
    struct epoll_event ev;
    int type = 0;
    socklen_t len = sizeof(type);

    if (linux_get_descriptor_type(kn) < 0)
        return (-1);
    kn->kn_epollfd = filter_epfd(filt);
    kn->kdata.kn_dupfd = -1;
    kn->data.events = except_events(kn);

    /* a socket's only: anything else is registered and never fires */
    if (kn->kn_flags & KNFL_REGULAR_FILE || getsockopt(kn->kev.ident, SOL_SOCKET, SO_TYPE, &type, &len) < 0)
        return (0);
    kn->kn_flags |= KNFL_EXCEPT_SOCKET;

    kn->kdata.kn_dupfd = _dup_4libkqueue(kn->kev.ident);
    fcntl(kn->kdata.kn_dupfd, F_SETFD, FD_CLOEXEC);
    memset(&ev, 0, sizeof(ev));
    ev.events = kn->data.events;
    ev.data.ptr = kn;
    if (epoll_ctl(kn->kn_epollfd, EPOLL_CTL_ADD, kn->kdata.kn_dupfd, &ev) < 0) {
        dbg_printf("epoll_ctl(2): %s", strerror(errno));
        return (-1);
    }
    return (0);
}

int
evfilt_except_knote_modify(struct filter *filt, struct knote *kn, const struct kevent64_s *kev)
{
    struct epoll_event ev;

    kn->kn_flags &= ~KNFL_HANGUP_PARKED;
    kn->data.events = except_events(kn);
    if (!except_watched(kn) || kn->kev.flags & EV_DISABLE)
        return (0);
    memset(&ev, 0, sizeof(ev));
    ev.events = kn->data.events;
    ev.data.ptr = kn;
    if (epoll_ctl(kn->kn_epollfd, EPOLL_CTL_MOD, kn->kdata.kn_dupfd, &ev) < 0) {
        dbg_printf("epoll_ctl(2): %s", strerror(errno));
        return (-1);
    }
    return (0);
}

int
evfilt_except_knote_delete(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_dupfd < 0)
        return (0);
    if (except_watched(kn) && !(kn->kev.flags & EV_DISABLE))
        (void) epoll_ctl(kn->kn_epollfd, EPOLL_CTL_DEL, kn->kdata.kn_dupfd, NULL);
    (void) __close_for_kqueue(kn->kdata.kn_dupfd);
    kn->kdata.kn_dupfd = -1;
    return (0);
}

int
evfilt_except_knote_enable(struct filter *filt, struct knote *kn)
{
    struct epoll_event ev;

    kn->kn_flags &= ~KNFL_HANGUP_PARKED;
    if (!except_watched(kn))
        return (0);
    memset(&ev, 0, sizeof(ev));
    ev.events = kn->data.events;
    ev.data.ptr = kn;
    if (epoll_ctl(kn->kn_epollfd, EPOLL_CTL_ADD, kn->kdata.kn_dupfd, &ev) < 0) {
        dbg_perror("epoll_ctl(2)");
        return (-1);
    }
    return (0);
}

int
evfilt_except_knote_disable(struct filter *filt, struct knote *kn)
{
    if (!except_watched(kn))
        return (0);
    if (epoll_ctl(kn->kn_epollfd, EPOLL_CTL_DEL, kn->kdata.kn_dupfd, NULL) < 0) {
        dbg_perror("epoll_ctl(2)");
        return (-1);
    }
    return (0);
}

const struct filter evfilt_except = {
    EVFILT_EXCEPT,
    NULL,
    NULL,
    evfilt_except_copyout,
    evfilt_except_knote_create,
    evfilt_except_knote_modify,
    evfilt_except_knote_delete,
    evfilt_except_knote_enable,
    evfilt_except_knote_disable,
};
