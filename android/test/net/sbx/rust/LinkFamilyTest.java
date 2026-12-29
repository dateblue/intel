package net.sbx.rust;

import java.net.InetAddress;

public final class LinkFamilyTest {
    private static int src(String address) throws Exception {
        return LinkFamily.source(InetAddress.getByName(address),0);
    }
    private static void check(boolean ok,String label) {
        if(!ok)throw new AssertionError(label);
    }
    private static LinkFamily.View wifi(int routes,int sources,int local) {
        return new LinkFamily.View("Wi-Fi",routes,sources,local,false);
    }
    public static void main(String[] args) throws Exception {
        int v4=src("192.168.1.5"),v6=src("2409:abcd:1:2::1234");
        check(v4==1 && v6==2,"physical addresses");
        for(String literal:new String[]{"fe80::5","fd00::1","2001:db8::4","::1","127.0.0.1",
                                       "2001:2::1","3fff:123::1","3ffe::1","2001:0::1","2002::1",
                                       "169.254.0.1","224.0.0.1","::","0.0.0.0"})
            check(src(literal)==0,"ignore "+literal);
        InetAddress a=InetAddress.getByName("2606:4700::1");
        check(src("2001:470::1")==2 && src("2603:c024::1")==2,"native IPv6 sources");
        check(LinkFamily.source(a,64)==0 && LinkFamily.source(a,8)==0,"DAD incomplete");

        // A VPN ULA and the Wi-Fi link-local address must not turn IPv4 into dual-stack.
        int actual=v4|src("fe80::1")|src("fd00::2");
        LinkFamily.View office=wifi(1,actual,0);
        check(office.policy==1 && office.describe(1).equals("Wi-Fi · IPv4 单栈"),"office IPv4");
        check(!office.describe(2).contains("单栈"),"inconsistent link and transport");
        check(wifi(3,v4,0).ready==1 && wifi(3,v4,0).policy==0,"stale IPv6 route");
        check(wifi(3,v4,0).describe(0).equals("Wi-Fi · IPv4 可用"),"keep IPv4 visible");
        check(LinkFamily.effectiveRoutes(3,v4,false)==3,"no positive kernel evidence");
        check(wifi(LinkFamily.effectiveRoutes(3,v4,true),v4,0).policy==1,"confirmed unreachable");
        check(LinkFamily.effectiveRoutes(3,v4|v6,true)==3,"new IPv6 source");
        check(wifi(1,v4|v6,0).policy==0,"IPv6 route pending");
        check(wifi(0,0,1).ready==1 && wifi(0,0,1).policy==0,"socket alone");
        check(wifi(3,v4|v6,0).describe(1).contains("双栈"),"IPv4 selected on dual-stack");
        check(wifi(1,v4|v6,2).policy==3 && wifi(3,v6,1).policy==3,"local route or CLAT");
        check(wifi(2,v6,0).policy==2 && wifi(2,v6,0).describe(0).contains("IPv6 单栈"),"IPv6 only");
        check(wifi(1,0,0).ready==0 && wifi(2,v4,0).ready==0,"no usable pair");
        LinkFamily.View mobile=new LinkFamily.View("移动网络",0,0,0,false);
        check(mobile.describe(2).equals("移动网络 · IPv6 已连通"),"partial 5G data");
        check(mobile.describe(0).equals("移动网络 · 暂无链路信息"),"no evidence");
        check(LinkFamily.strategy("prefer_ipv6").equals("IPv6 优先"),"preference");
        check(LinkFamily.connection("KR-xhttp",1,2).equals("IPv4"),"live before last");
        check(LinkFamily.connection("KR-xhttp",3,1).equals("IPv4 + IPv6"),"concurrent families");
        check(LinkFamily.connection("KR-xhttp",0,2).equals("空闲 · 上次 IPv6"),"idle");
        check(LinkFamily.connection("SG-hy2",0,0).equals("等待应用访问"),"new selection");
        check(LinkFamily.connection("DIRECT",0,0).equals("直连"),"direct mode");
        LinkFamily.V6Evidence evidence = new LinkFamily.V6Evidence();
        check(!evidence.missing(3,1,true,0), "one failure during DHCP");
        check(!evidence.missing(3,1,true,70), "duplicate callbacks");
        check(evidence.missing(3,1,true,850), "IPv4 with stale IPv6 route");
        check(!evidence.missing(3,3,true,900), "real IPv6 restored");
        check(!evidence.missing(1,3,true,1000), "address awaiting route");
        check(!evidence.missing(1,3,false,1800), "permission failure or working socket");
        check(!evidence.missing(1,3,true,1900), "reset after inconclusive lookup");
        check(evidence.missing(1,3,true,2800), "IPv4 with stale IPv6 address");
        check(!new LinkFamily.V6Evidence().missing(1,3,true,3700), "new network");
        check(!evidence.missing(2,2,true,4800), "native IPv6 survives handoff");
        System.out.println("Android physical network and dashboard tests passed");
    }
}
