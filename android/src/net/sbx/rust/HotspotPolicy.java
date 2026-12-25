package net.sbx.rust;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** Android-free policy. Numeric addresses only. Never substitute wildcard for a bad input. */
final class HotspotPolicy {
    static final int DEFAULT_PORT=7890;
    final boolean lan, sharing;
    final int port;
    final String pinned;
    final Set<String> clients;

    static final class Link {
        final String name, ip;
        final int prefix,index;
        Link(String name,int index,String ip,int prefix){
            this.name=name;this.index=index;this.ip=ip;this.prefix=prefix;
        }
        boolean usable(){
            if(index<=0 || name==null || prefix<16 || prefix>30 || !isPrivate(ip))return false;
            int hostMask=-1>>>prefix;
            int bits=parse(ip)&hostMask;
            return bits!=0 && bits!=hostMask;
        }
        boolean contains(String host){
            if(!usable() || !isPrivate(host))return false;
            int mask=-1>>>prefix, client=parse(host), server=parse(ip);
            return client!=server && ((client^server)&~mask)==0 &&
                (client&mask)!=0 && (client&mask)!=mask;
        }
        boolean wifiLike(){
            String n=name.toLowerCase(Locale.ROOT);
            return n.matches("(?:wlan|swlan|softap|sap|ap|wifi|wifi_ap|ap_br|br_wlan|ap_br_wlan|ap_br_wifi)[0-9_.-]*")
                && !n.contains("p2p") && !n.contains("aware") && !n.contains("sta");
        }
    }

    static final class Selection {
        final Link link;
        final String message;
        Selection(Link link,String message){this.link=link;this.message=message;}
    }

    HotspotPolicy(boolean lan,boolean sharing,int port,String pinned,String raw){
        this.lan=lan;
        this.sharing=lan && sharing;
        if(port<1024 || port>65535)throw new IllegalArgumentException("端口范围为 1024 至 65535");
        this.port=port;
        this.pinned=pinned.trim();
        if(!this.pinned.isEmpty() && !isPrivate(this.pinned))
            throw new IllegalArgumentException("请输入手机热点的私有 IPv4 地址，或留空自动识别");
        clients=new LinkedHashSet<>();
        if(!raw.trim().isEmpty())for(String token:raw.replace('，',',').split(",",-1)){
            String ip=token.trim();
            if(!isPrivate(ip) || !clients.add(ip) || clients.size()>32)
                throw new IllegalArgumentException("请填写最多 32 个不同的设备私有 IPv4 地址，用逗号分隔");
        }
    }
    private static int parse(String ip){
        if(ip==null || ip.length()<7 || ip.length()>15)return 0;
        String[] parts=ip.split("\\.",-1);
        if(parts.length!=4)return 0;
        int value=0;
        for(String s:parts){
            if(!s.matches("0|[1-9][0-9]{0,2}"))return 0;
            int octet=Integer.parseInt(s);
            if(octet>255)return 0;
            value=(value<<8)|octet;
        }
        return value;
    }
    static boolean isPrivate(String ip){
        int x=parse(ip);
        return (x>>>24)==10 || (x>>>20)==0xac1 || (x>>>16)==0xc0a8;
    }
    String clientList(){return String.join(",",clients);}
    String command(Link link){
        if(!sharing || link==null || !link.usable() || (!pinned.isEmpty() && !pinned.equals(link.ip)))return "-";
        for(String ip:clients)if(!link.contains(ip))return "-";
        return link.ip+"/"+link.prefix+" "+port+" "+link.index+" "+(clients.isEmpty()?"*":clientList());
    }

    // An empty system list is authoritative. null means the legacy heuristic.
    Selection select(Collection<Link> links, Set<String> excluded, Set<String> tethered){
        if(!sharing)return new Selection(null,"共享已关闭");
        ArrayList<Link> candidates=new ArrayList<>();
        for(Link link:links){
            if(!link.usable() || excluded.contains(link.name) || excluded.contains(link.ip))continue;
            if(tethered!=null ? !tethered.contains(link.name) : !link.wifiLike())continue;
            if(!pinned.isEmpty() && !pinned.equals(link.ip))continue;
            candidates.add(link);
        }
        if(candidates.isEmpty())return new Selection(null,pinned.isEmpty()?
            "等待 Wi-Fi 热点，请先在系统中开启热点":"未找到指定的热点地址，请检查地址或清空后自动识别");
        if(candidates.size()!=1)return new Selection(null,"检测到多个候选地址，请指定手机热点 IPv4");
        Link link=candidates.get(0);
        for(String ip:clients)if(!link.contains(ip))
            return new Selection(null,"设备 "+ip+" 不在当前热点 "+link.ip+"/"+link.prefix+" 内");
        return new Selection(link,"");
    }
}
