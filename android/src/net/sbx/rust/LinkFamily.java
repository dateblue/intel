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
        // Keep the native public source test in sync with the desktop core.
        int hi = ((b[0]&255)<<8) | (b[1]&255);
        int lo = ((b[2]&255)<<8) | (b[3]&255);
        if (hi == 0x2002 || hi == 0x3ffe || (hi == 0x3fff && lo <= 0x0fff)) return 0;
        if (hi == 0x2001 && (lo == 0 || lo == 0xdb8 ||
                (lo == 2 && b[4] == 0 && b[5] == 0))) return 0;
        return 2;
    }
    // A missing route for one family cannot erase a valid path for the other.
    // The UI and the strict DNS mask have deliberately different contracts.
    static int classify(int routes,int sources,int local) {
        return ((routes & sources) | local) & 3;
    }
    static int policy(int routes,int sources,int local) {
        int ready=classify(routes,sources,local);
        if(ready==3)return 3;
        // Never force single-stack based on a socket alone. Android can
        // deliver the two address families in successive callbacks.
        if((routes & sources & ready)==0)return 0;
        return ready==((routes | sources | local)&3) ? ready : 0;
    }
    // A leftover IPv6 default route with no usable source is common on
    // IPv4 Wi-Fi. Require a repeated, explicit kernel error before discounting
    // that route. Permission failures and missing snapshots are inconclusive.
    static int effectiveRoutes(int routes,int sources,boolean confirmedNoV6) {
        if(confirmedNoV6 && (routes & 1)!=0 && sources==1)return routes & ~2;
        return routes;
    }
    // One instance per Android Network. A partial route/address pair is
    // inconclusive until two independent, spaced kernel failures. Repeated
    // capability callbacks and other radios must not increment the counter.
    static final class V6Evidence {
        private int shape;
        private long first;
        boolean missing(int routes, int sources, boolean unreachable, long now) {
            boolean partial = (routes == 3 && sources == 1) || (routes == 1 && sources == 3);
            if (!partial || !unreachable) {
                shape = 0;
                return false;
            }
            int key = (routes << 2) | sources;
            if (shape != key || now < first) {
                shape = key;
                first = now;
                return false;
            }
            return now - first >= 500;
        }
    }
    static final class View {
        final String transport;
        final int ready, policy;
        final boolean checking;
        View(String name,int routes,int sources,int local,boolean checking) {
            this.transport=name;
            this.ready=classify(routes,sources,local);
            this.policy=LinkFamily.policy(routes,sources,local);
            this.checking=checking;
        }
        String describe(int verified) {
            String name=transport.isEmpty()?"":transport+" · ";
            if(ready==3)return name+"双栈 IPv4 + IPv6";
            if(ready!=0 && policy==ready && (verified & ~ready)==0)
                return name+family(ready)+" 单栈";
            if(verified==3)return name+"IPv4 + IPv6 已连通";
            if(verified!=0)return name+family(verified)+" 已连通";
            if(ready!=0)return name+family(ready)+" 可用";
            return name+(checking?"检测中":"暂无链路信息");
        }
    }
    static String family(int mask) {
        switch(mask) {
            case 1:return "IPv4";
            case 2:return "IPv6";
            case 3:return "IPv4 + IPv6";
            default:return "";
        }
    }
    static String connection(String node,int active,int last) {
        if("DIRECT".equals(node))return "直连";
        if("REJECT".equals(node))return "已拦截";
        if(active!=0)return family(active);
        if(last!=0)return "空闲 · 上次 "+family(last);
        return "等待应用访问";
    }
    static String strategy(String name) {
        switch (name) {
            case "prefer_ipv6": return "IPv6 优先";
            case "prefer_ipv4": return "IPv4 优先";
            case "ipv6_only": return "仅 IPv6";
            case "ipv4_only": return "仅 IPv4";
            default: return "自动";
        }
    }
    private LinkFamily() {}
}
