package net.sbx.rust;

/**
 * One session per process. A Stop before native preparation is remembered.
 * The next Start is admitted only when the previous worker has closed its TUN.
 * The callback only signals Rust's cancellation token. It never joins the worker.
 */
final class VpnSession {
    private long sequence = System.nanoTime() & Long.MAX_VALUE;
    private long current;
    private boolean attached, stopping;
    private Runnable signal;

    synchronized long begin() {
        if (current != 0) return 0;
        if (++sequence == 0) ++sequence;
        current = sequence;
        stopping = attached = false;
        signal = null;
        return current;
    }
    synchronized long id() { return current; }
    synchronized boolean stopping() { return stopping; }
    synchronized boolean attach(long id) {
        if (id == 0 || id != current || attached) return false;
        attached = true;
        return true;
    }
    synchronized void prepared(long id, Runnable cancel) {
        if (id == 0 || id != current || !attached || signal != null)
            throw new IllegalStateException("wrong VPN generation");
        signal = cancel;
        if (stopping) signal.run();
    }
    synchronized boolean stop(long id) {
        if (id == 0 || id != current || stopping) return false;
        stopping = true;
        if (signal != null) signal.run();
        return true;
    }
    synchronized boolean finish(long id) {
        if (id == 0 || id != current) return false;
        current = 0;
        stopping = attached = false;
        signal = null;
        return true;
    }
}
