package net.sbx.rust;

import java.net.InetAddress;

public final class LinkFamilyTest {
    private static int src(String address) throws Exception {
        return LinkFamily.source(InetAddress.getByName(address), 0);
    }
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("underlying network family");
    }
    public static void main(String[] args) throws Exception {
        int v4=src("192.0.2.8"), v6=src("2606:4700:4700::1111");
        check(v4==1 && v6==2);
        check(LinkFamily.mask(3,v4 | src("fe80::1") | src("fd00::2"))==0);
        check(LinkFamily.mask(3,v4|v6)==3 && LinkFamily.mask(2,v6)==2);
        check(LinkFamily.mask(1,v4|v6)==0 && LinkFamily.mask(0,v4)==0);
        check(LinkFamily.mask(1,v4)==1 && LinkFamily.mask(3,v4)==0);
        int mobile=src("2409:abcd:1:2::1234");
        check(mobile==2 && LinkFamily.classify(1, v4|mobile, 2)==3);
        check(LinkFamily.classify(1,v4,3)==3 && LinkFamily.classify(0,0,2)==2);
        check(LinkFamily.classify(3,v6,1)==3 && LinkFamily.classify(0,0,0)==0);
        check(LinkFamily.classify(1,0,0)==0 && LinkFamily.classify(2,v4,0)==0);
        check(LinkFamily.strategy("prefer_ipv6").equals("IPv6 优先"));
        check(src("2001:db8::4")==0 && src("127.0.0.1")==0);
        check(LinkFamily.source(InetAddress.getByName("2606:4700::1"),64)==0);
        check("IPv4".equals(LinkFamily.label(1)) && "IPv6".equals(LinkFamily.label(2)));
        check(!LinkFamily.label(0).equals(LinkFamily.label(3)));
        System.out.println("Android physical link tests passed");
    }
}
