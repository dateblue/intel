package net.sbx.rust;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.ToIntFunction;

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
        final boolean restricted;
        Link(String name,int index,String ip,int prefix){
            this(name,index,ip,prefix,false);
        }
        Link(String name,int index,String ip,int prefix,boolean restricted){
            this.name=name;this.index=index;this.ip=ip;this.prefix=prefix;this.restricted=restricted;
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
        boolean blockedType(){
            String n=name.toLowerCase(Locale.ROOT);
            return n.matches("(?:rmnet|ccmni|pdp|wwan|v4-|clat|radio|r_rmnet|cell|apn|tun|utun|tap|ppp|vpn|ipsec|wg|eth|veth|enp|usb|rndis|bt|bnep|docker|dummy).*")
                || n.matches("lo[0-9]*") || n.contains("p2p") || n.contains("aware") || n.contains("sta");
        }
        boolean wifiLike(){
            String n=name.toLowerCase(Locale.ROOT);
            return !blockedType() && n.matches("(?:wlan|swlan|wl|softap|sap|ap|wifi)[0-9_.-]*(?:(?:br|wlan|wifi|ap|softap)[0-9_.-]*)*|br[_-](?:wlan|wifi|ap)[0-9_.-]*");
        }
        boolean bridgeLike(){
            return name.toLowerCase(Locale.ROOT).matches("(?:br|bridge|softap_br|ap_bridge)[0-9_.-]+");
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
    boolean direct(){return sharing && !pinned.isEmpty() && !clients.isEmpty();}
    String clientList(){return String.join(",",clients);}
    String command(Link link){
        if(!sharing || link==null || !link.usable() || (!pinned.isEmpty() && !pinned.equals(link.ip)))return "-";
        if(link.blockedType() || (link.restricted && clients.isEmpty()))return "-";
        for(String ip:clients)if(!link.contains(ip))return "-";
        return link.ip+"/"+link.prefix+" "+port+" "+link.index+" "+(clients.isEmpty()?"*":clientList());
    }

    // A positive token for address-only leases. Rust compares it on renewals,
    // but binds to the checked IPv4 literal, never to a guessed device index.
    private static final int ADDRESS_ONLY=Integer.MAX_VALUE;
    private String badClient(Link link){
        for(String ip:clients)if(!link.contains(ip))return ip;
        return null;
    }
    private Selection check(Link link){
        if(!link.usable())return new Selection(null,"无法确认热点子网，请检查地址和设备名单");
        String bad=badClient(link);
        if(bad!=null)return new Selection(null,"设备 "+bad+" 不在允许范围 "+link.ip+"/"+link.prefix+" 内");
        return new Selection(link,"");
    }
    // Missing prefix information must never create a wildcard ACL. The /24
    // here is an extra proximity limit on an explicit list, not a subnet grant.
    private Link limited(Link found,String ip){
        int prefix=found==null?0:found.prefix;
        if(prefix<=0 || (prefix==32 && (direct() || found.wifiLike())))prefix=24;
        return new Link(found==null?"IPv4":found.name,
            found==null || found.index<=0?ADDRESS_ONLY:found.index,ip,prefix,true);
    }

    // The operator supplied both the concrete gateway and a nonempty client
    // list. An unclassified Android Network is NOT evidence of an uplink.
    // Only accept the pinned IP. Never derive a listener from a different IP.
    Selection manual(Link found,boolean vpnAddress,boolean activeUplink){
        if(!direct())return new Selection(null,"手动绑定需要热点网关和允许的设备 IPv4");
        if(vpnAddress)return new Selection(null,"该地址是本应用 VPN 的隧道地址，请检查热点网关");
        if(activeUplink)return new Selection(null,"该地址是当前上网接口的 IPv4，请检查热点网关");
        if(found!=null){
            if(!pinned.equals(found.ip))return new Selection(null,"本机接口地址已变化，请核对热点网关");
            if(found.blockedType())return new Selection(null,"该地址对应非热点接口 "+found.name+"，请核对热点网关");
        }
        return check(limited(found,pinned));
    }

    // Auto discovery and pins without an explicit device list retain strict
    // interface checks. Only manual() accepts an unclassified address with ACL.
    Selection select(Collection<Link> links, Set<String> excluded, Set<String> tethered,
                     String routed){
        if(!sharing)return new Selection(null,"共享已关闭");
        if(direct())throw new IllegalStateException("manual binding must not run auto discovery");
        if(!pinned.isEmpty()){
            if(excluded.contains(pinned))return new Selection(null,"系统未确认这个热点。核对网关后，请同时填写允许的设备 IPv4");
            Link match=null;
            for(Link link:links)if(pinned.equals(link.ip)){
                if(excluded.contains(link.name) || link.blockedType())
                    return new Selection(null,"指定地址所在接口已排除，请核对热点网关");
                if(match!=null)return new Selection(null,"指定地址出现在多个接口，已暂停共享");
                match=link;
            }
            if(match!=null && match.usable() &&
                    (tethered!=null?tethered.contains(match.name):match.wifiLike()))
                return check(match);
            return new Selection(null,"系统未确认该热点，请同时填写允许的设备 IPv4");
        }

        ArrayList<Link> candidates=new ArrayList<>();
        boolean sawRoute=false;
        for(Link link:links){
            if(link.ip.equals(routed))sawRoute=true;
            if(!isPrivate(link.ip) || excluded.contains(link.name) ||
                   excluded.contains(link.ip) || link.blockedType())continue;
            boolean standard=tethered==null?link.wifiLike():tethered.contains(link.name);
            if(standard && link.usable())candidates.add(link);
            else if(!clients.isEmpty() && (standard || link.ip.equals(routed) ||
                        ((tethered==null || tethered.isEmpty()) && (link.wifiLike() || link.bridgeLike())))){
                Link fallback=limited(link,link.ip);
                if(fallback.usable() && badClient(fallback)==null)candidates.add(fallback);
            }
        }
        if(candidates.isEmpty() && !sawRoute && !clients.isEmpty() && isPrivate(routed) &&
                !excluded.contains(routed)){
            Link hidden=limited(null,routed);
            if(hidden.usable() && badClient(hidden)==null)candidates.add(hidden);
        }
        if(candidates.isEmpty())return new Selection(null,"未识别到热点，请填写手机热点 IPv4 和允许的设备 IPv4");
        if(candidates.size()>1 && !clients.isEmpty()){
            candidates.removeIf(link->badClient(link)!=null);
            if(candidates.isEmpty())return new Selection(null,"没有与设备名单匹配的热点，请检查设备地址");
        }
        if(candidates.size()!=1)return new Selection(null,"检测到多个候选地址，请指定手机热点 IPv4");
        return check(candidates.get(0));
    }

    // The first attempt goes straight to the real TCP listener. The native
    // heartbeat reuses its socket, so revalidate address ownership on renewals.
    static final class Lease {
        private final ToIntFunction<String> apply;
        private final Predicate<String> isLocal;
        private String active="";
        Lease(ToIntFunction<String> apply,Predicate<String> isLocal){
            this.apply=apply;this.isLocal=isLocal;
        }
        void stop(){
            if(!active.isEmpty()){apply.applyAsInt("-");active="";}
        }
        int update(HotspotPolicy policy,Link link){
            String command=policy.command(link);
            if(command.equals("-")){stop();return -1;}
            if(!active.equals(command))stop();
            else if(link.restricted && !isLocal.test(link.ip)){stop();return -3;}
            int code=apply.applyAsInt(command);
            active=code==1?command:"";
            return code;
        }
    }
}
