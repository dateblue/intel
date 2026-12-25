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
        check(auto.select(all,Set.of("wlan1"),null,"").link==phone);
        check(auto.select(all,Set.of("192.168.0.151"),null,"").link==phone);
        check(auto.select(all,Set.of(),null,"").link==null); // ambiguous, do not guess
        check(auto.select(all,Set.of(),Set.of(),"").link==null); // AP off on API 36
        check(auto.select(all,Set.of(),Set.of("vendor_ap_42"),"").link==other);
        check(auto.select(all,Set.of("wlan0"),Set.of("wlan0"),"").link==null);
        check(auto.select(List.of(wan,sta,vpn),Set.of("wlan1"),null,"").link==null);
        check(auto.command(phone).equals("10.23.45.240/24 7890 44 *"));
        HotspotPolicy two=new HotspotPolicy(true,true,8899,"10.23.45.240","10.23.45.5， 10.23.45.57");
        check(two.manual(phone,false,false).link.ip.equals(phone.ip));
        check(two.command(phone).equals("10.23.45.240/24 8899 44 10.23.45.5,10.23.45.57"));
        check(two.command(sta).equals("-"));
        check(two.manual(null,false,false).link.restricted);
        check(auto.select(List.of(link("ap0","192.168.43.1")),Set.of(),null,"").link!=null);
        check(auto.select(List.of(link("apn0","10.0.0.5")),Set.of(),null,"").link==null);
        check(auto.select(List.of(link("ap_br_wlan2","192.168.12.1")),Set.of(),null,"").link!=null);
        check(auto.select(List.of(link("p2p0","192.168.49.1")),Set.of(),null,"").link==null);
        check(auto.select(List.of(link("wlan0","203.0.113.2")),Set.of(),null,"").link==null);
        for(String s:List.of("10.23.45.0","10.23.45.255","10.23.45.240","10.23.46.57")){
            HotspotPolicy p=new HotspotPolicy(true,true,7890,"",s);
            check(p.command(phone).equals("-"));
            check(p.select(all,Set.of(),Set.of("wlan0"),"").link==null);
        }
        for(String s:List.of("0.0.0.0","localhost","127.0.0.1","::","12.0.0.1","10.01.2.3","192.168.0.256","10.1.2.","172.32.1.1")){
            invalid(s,7890,"");invalid("",7890,s);
        }
        invalid("",7890,"10.1.2.3,");
        invalid("",7890,"10.1.2.3,10.1.2.3");
        invalid("",65536,"");invalid("",1023,"");
        check(!new HotspotPolicy.Link("wlan0",1,"10.1.1.1",8).usable());
        check(!new HotspotPolicy.Link("wlan0",1,"10.1.1.1",32).usable());
        String gw=phone.ip, peers="10.23.45.5,10.23.45.57";
        HotspotPolicy pin=new HotspotPolicy(true,true,7890,gw,peers);
        HotspotPolicy byList=new HotspotPolicy(true,true,7890,"",peers);
        HotspotPolicy noList=new HotspotPolicy(true,true,7890,gw,"");
        HotspotPolicy.Link hidden=pin.manual(null,false,false).link;
        check(hidden!=null && hidden.restricted);
        check(pin.command(hidden).equals(gw+"/24 7890 2147483647 "+peers));
        check(auto.command(hidden).equals("-"));
        check(noList.select(List.of(),Set.of(),Set.of(),"").link==null);
        check(pin.manual(sta,false,false).link==null); // different IP
        check(noList.manual(phone,false,false).link==null);
        check(byList.manual(phone,false,false).link==null);
        check(pin.manual(phone,false,true).link==null); // active IPv4 default route
        check(pin.manual(phone,true,false).link==null); // explicit VPN address
        check(!HotspotPolicy.isPrivate("100.64.0.1"));
        check(pin.manual(new HotspotPolicy.Link("oem0",0,gw,32),false,false).link.restricted);
        check(pin.manual(phone,false,false).link.ip.equals(gw));
        check(pin.command(pin.manual(phone,false,false).link).equals(gw+"/24 7890 44 "+peers));
        check(!pin.command(hidden).contains("*"));
        check(new HotspotPolicy(false,true,7890,gw,peers).manual(phone,false,false).link==null);
        check(pin.manual(null,true,false).link==null);
        check(byList.select(List.of(),Set.of(),Set.of(),gw).link.restricted);
        check(byList.select(List.of(),Set.of(gw),Set.of(),gw).link==null);
        check(byList.select(List.of(),Set.of(),Set.of(),"").link==null);
        check(byList.select(List.of(phone),Set.of(),Set.of(),"").link.restricted);
        check(pin.direct() && !noList.direct() && !byList.direct());
        java.util.ArrayList<String> sent=new java.util.ArrayList<>();
        boolean[] owner={false};
        int[] result={-3};
        HotspotPolicy.Lease lease=new HotspotPolicy.Lease(cmd->{
            sent.add(cmd);return cmd.equals("-")?0:result[0];
        },addr->owner[0] && addr.equals(gw));
        check(lease.update(pin,hidden)==-3 && sent.equals(List.of(pin.command(hidden))));
        result[0]=-2;
        check(lease.update(pin,hidden)==-2); // port busy should be surfaced
        result[0]=1;
        check(lease.update(pin,hidden)==1); // direct first bind, no callback or preflight
        owner[0]=true;
        check(lease.update(pin,hidden)==1);
        owner[0]=false;
        check(lease.update(pin,hidden)==-3 && sent.get(4).equals("-"));
        lease.stop();
        check(sent.size()==5); // already stopped
        check(lease.update(pin,hidden)==1);
        check(lease.update(auto,hidden)==-1 && sent.get(6).equals("-"));
        check(lease.update(pin,hidden)==1);
        lease.stop();
        check(sent.get(8).equals("-"));
        check(byList.select(List.of(phone,sta),Set.of(),null,"").link==phone);
        for(String name:List.of("br0","bridge0","ap_bridge1","wlan0_ap","vendor_hotspot")){
            HotspotPolicy.Link unusual=link(name,gw);
            check(pin.manual(unusual,false,false).link!=null);
            check(byList.select(List.of(unusual),Set.of(),Set.of(),gw).link!=null);
            check(pin.manual(unusual,false,true).link==null);
        }
        for(String name:List.of("rmnet_data0","tun0","ccmni1","wlan0_sta","p2p0","eth0","rndis0","apn0")){
            HotspotPolicy.Link blocked=link(name,gw);
            check(pin.manual(blocked,false,false).link==null);
            check(byList.select(List.of(blocked),Set.of(),Set.of(),gw).link==null);
        }
        for(int prefix:List.of(0,24,32)){
            HotspotPolicy.Link partial=new HotspotPolicy.Link("wlan0",0,gw,prefix);
            check(pin.manual(partial,false,false).link.restricted);
            check(auto.select(List.of(partial),Set.of(),null,"").link==null);
        }
        check(pin.manual(new HotspotPolicy.Link("wlan0",9,gw,27),false,false).link==null);
        for(String ip:List.of("10.23.45.0","10.23.45.255","10.23.45.240","10.23.46.57")){
            HotspotPolicy bad=new HotspotPolicy(true,true,7890,gw,ip);
            check(bad.manual(null,false,false).link==null);
        }
        check(!HotspotProbe.local("0.0.0.0") && !HotspotProbe.local("127.0.0.1"));
        check(HotspotProbe.routeTo("example.com").isEmpty());
        System.out.println("PASS exact gateway independent of discovery, uplink and VPN guards, hidden interfaces, empty AP reports, local bind checks, ACL, uplink isolation and IP changes");
    }
}
