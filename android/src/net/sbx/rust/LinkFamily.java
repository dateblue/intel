package net.sbx.rust;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;

// Only called for the underlying network, never the addresses of the VPN TUN.
final class LinkFamily {
    static int source(InetAddress a, int flags) {
        // Linux IFA_F_DADFAILED, IFA_F_TENTATIVE. Deprecated sources can remain
        // usable while an RA is being renewed. Link-local addresses cannot
        // establish reachability to a public QUIC endpoint.
        if ((flags & (0x08 | 0x40)) != 0 || a.isAnyLocalAddress() ||
                a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isMulticastAddress()) return 0;
        if (a instanceof Inet4Address) return 1;
        if (!(a instanceof Inet6Address)) return 0;
        byte[] b = a.getAddress();
        if ((b[0] & 0xe0) != 0x20) return 0;
        if (b[0] == 0x20 && b[1] == 1 && b[2] == 13 && (b[3]&255) == 184) return 0;
        return 2;
    }
    static int mask(int routes, int sources) {
        // Unknown is intentionally distinct from an IPv4-only result. Let
        // the application race when the OS provides incomplete information.
        return routes & sources & 3;
    }
    static String label(int mask) {
        switch (mask) {
            case 1: return "IPv4";
            case 2: return "IPv6";
            case 3: return "双栈";
            default: return "待确认";
        }
    }
    private LinkFamily() {}
}
