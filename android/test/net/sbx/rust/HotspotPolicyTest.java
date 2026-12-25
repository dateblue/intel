package net.sbx.rust;

import java.util.List;
import java.util.Set;

public final class HotspotPolicyTest {
    static void check(boolean test){if(!test)throw new AssertionError();}
    static HotspotPolicy.Link link(String name,String ip){return new HotspotPolicy.Link(name,44,ip,24);}
    static void invalid(String addr,int port,String peers){
        try{new HotspotPolicy(true,true,port,addr,peers);throw new AssertionError(peers);}
        catch(IllegalArgumentException expected){}
    }
    public static void main(String[] args){
        HotspotPolicy.Link phone=link("wlan0","10.23.45.240");
        HotspotPolicy.Link wan=link("rmnet_data1","10.10.1.55");
        HotspotPolicy.Link sta=link("wlan1","192.168.0.151");
        HotspotPolicy.Link vpn=link("tun0","172.19.0.1");
        HotspotPolicy.Link other=link("vendor_ap_42","172.17.50.6");
        List<HotspotPolicy.Link> all=List.of(phone,wan,sta,vpn,other);
        HotspotPolicy auto=new HotspotPolicy(true,true,7890,"","");
        check(!new HotspotPolicy(false,true,7890,"","").sharing);
        check(new HotspotPolicy(true,false,7890,"","").command(phone).equals("-"));
        check(auto.select(all,Set.of("wlan1"),null).link==phone);
        check(auto.select(all,Set.of("192.168.0.151"),null).link==phone);
        check(auto.select(all,Set.of(),null).link==null); // ambiguous, do not guess
        check(auto.select(all,Set.of(),Set.of()).link==null); // AP off on API 36
        check(auto.select(all,Set.of(),Set.of("vendor_ap_42")).link==other);
        check(auto.select(all,Set.of("wlan0"),Set.of("wlan0")).link==null);
        check(auto.select(List.of(wan,sta,vpn),Set.of("wlan1"),null).link==null);
        check(auto.command(phone).equals("10.23.45.240/24 7890 44 *"));
        HotspotPolicy two=new HotspotPolicy(true,true,8899,"10.23.45.240","10.23.45.5， 10.23.45.57");
        check(two.select(all,Set.of(),null).link==phone);
        check(two.command(phone).equals("10.23.45.240/24 8899 44 10.23.45.5,10.23.45.57"));
        check(two.command(sta).equals("-"));
        check(two.select(List.of(sta),Set.of(),null).link==null);
        check(auto.select(List.of(link("ap0","192.168.43.1")),Set.of(),null).link!=null);
        check(auto.select(List.of(link("apn0","10.0.0.5")),Set.of(),null).link==null);
        check(auto.select(List.of(link("ap_br_wlan2","192.168.12.1")),Set.of(),null).link!=null);
        check(auto.select(List.of(link("p2p0","192.168.49.1")),Set.of(),null).link==null);
        check(auto.select(List.of(link("wlan0","203.0.113.2")),Set.of(),null).link==null);
        for(String s:List.of("10.23.45.0","10.23.45.255","10.23.45.240","10.23.46.57")){
            HotspotPolicy p=new HotspotPolicy(true,true,7890,"",s);
            check(p.command(phone).equals("-"));
            check(p.select(all,Set.of(),Set.of("wlan0")).link==null);
        }
        for(String s:List.of("0.0.0.0","localhost","127.0.0.1","::","12.0.0.1","10.01.2.3","192.168.0.256","10.1.2.","172.32.1.1")){
            invalid(s,7890,"");invalid("",7890,s);
        }
        invalid("",7890,"10.1.2.3,");
        invalid("",7890,"10.1.2.3,10.1.2.3");
        invalid("",65536,"");invalid("",1023,"");
        check(!new HotspotPolicy.Link("wlan0",1,"10.1.1.1",8).usable());
        check(!new HotspotPolicy.Link("wlan0",1,"10.1.1.1",32).usable());
        System.out.println("PASS hotspot selection, upstream isolation, IP changes, client ACL and malformed input");
    }
}
