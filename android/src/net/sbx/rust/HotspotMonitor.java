package net.sbx.rust;

import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.TetheringInterface;
import android.net.TetheringManager;
import android.os.Build;
import android.os.Handler;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;

/** Uses the existing VPN uplink worker. No discovery polling while disabled. */
final class HotspotMonitor implements SharedPreferences.OnSharedPreferenceChangeListener {
    private final Vpn service;
    private final Handler handler;
    private final HotspotPrefs settings;
    private final ConnectivityManager cm;
    private final Set<String> vpnAddresses;
    private final Runnable scan=this::tick;
    private boolean closed;
    private Runnable unregister;
    private Set<String> wifiAP;
    private String lastCandidate="";
    private final HotspotPolicy.Lease lease=new HotspotPolicy.Lease(
        value->Vpn.updateHotspot(value.getBytes(StandardCharsets.US_ASCII)),HotspotProbe::local);
    private boolean reportFailed;
    private int registration;

    HotspotMonitor(Vpn service,Handler handler,Set<String> vpnAddresses){
        this.vpnAddresses=new HashSet<>(vpnAddresses);
        this.service=service;
        this.handler=handler;
        settings=new HotspotPrefs(service);
        cm=service.getSystemService(ConnectivityManager.class);
    }
    synchronized void start(){
        if(closed)return;
        settings.prefs.registerOnSharedPreferenceChangeListener(this);
        handler.post(scan);
    }
    @Override public synchronized void onSharedPreferenceChanged(SharedPreferences p,String k){
        if(!closed){
            // Revoke the old allowance immediately. The new one requires fresh discovery.
            Vpn.shareDiagnostics="";
            disable("正在更新共享设置");
            lastCandidate="";
            again(0);
        }
    }
    private void again(long delay){
        handler.removeCallbacks(scan);
        handler.postDelayed(scan,delay);
    }
    private void disable(String reason){
        lease.stop();
        Vpn.shareStatus=reason;
    }
    private synchronized void onInterfaces(int id,Set<String> names){
        if(closed || unregister==null || id!=registration)return;
        if(!names.equals(wifiAP)){
            wifiAP=names;
            lastCandidate="";
            disable("正在检查热点");
            again(0);
        }
    }
    private void stopCallback(){
        if(unregister!=null)try{unregister.run();}catch(RuntimeException ignored){}
        unregister=null;wifiAP=null;reportFailed=false;registration++;
        Vpn.shareDiagnostics="";
    }
    synchronized void close(){
        closed=true;
        settings.prefs.unregisterOnSharedPreferenceChangeListener(this);
        handler.removeCallbacks(scan);
        disable("共享已关闭");
        stopCallback();
    }
    // Isolate API 36 references from devices that do not have these classes.
    private static final class Api36 {
        static Runnable register(HotspotMonitor target,int id){
            TetheringManager tm=target.service.getSystemService(TetheringManager.class);
            if(tm==null)throw new IllegalStateException();
            TetheringManager.TetheringEventCallback cb=new TetheringManager.TetheringEventCallback(){
                @Override public void onTetheredInterfacesChanged(Set<TetheringInterface> interfaces){
                    HashSet<String> names=new HashSet<>();
                    for(TetheringInterface item:interfaces)
                        if(item.getType()==TetheringManager.TETHERING_WIFI)names.add(item.getInterface());
                    target.onInterfaces(id,names);
                }
            };
            tm.registerTetheringEventCallback(target.handler::post,cb);
            return ()->tm.unregisterTetheringEventCallback(cb);
        }
    }

    // On API 35+ Android can expose an address-providing network in getAllNetworks.
    // Keep normal Wi-Fi clients, cellular, P2P, Ethernet and the VPN excluded.
    private static boolean downstream(NetworkCapabilities caps,LinkProperties lp,boolean reported){
        if(caps==null || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            || caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
            || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_WIFI_P2P))return false;
        for(RouteInfo route:lp.getRoutes()){
            InetAddress gw=route.getGateway();
            if(route.isDefaultRoute() && gw instanceof Inet4Address && !gw.isAnyLocalAddress())return false;
        }
        // TetheringManager explicitly identified this interface as a Wi-Fi AP.
        // A generic Internet flag alone must not cancel that positive signal.
        if(reported)return true;
        return Build.VERSION.SDK_INT>=35 && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_LOCAL_NETWORK)
            && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }

    private static void record(LinkedHashMap<String,HotspotPolicy.Link> links,
                               String name,int index,InetAddress addr,int prefix){
        if(name==null || !(addr instanceof Inet4Address))return;
        String ip=addr.getHostAddress();
        if(!HotspotPolicy.isPrivate(ip))return;
        String key=name+"/"+ip;
        HotspotPolicy.Link prev=links.get(key);
        if(prev!=null){
            if(index<=0)index=prev.index;
            if(prefix<=0 || (prev.prefix>=16 && prev.prefix<=30))prefix=prev.prefix;
        }
        links.put(key,new HotspotPolicy.Link(name,index,ip,prefix));
    }
    private static void readInterfaces(LinkedHashMap<String,HotspotPolicy.Link> links){
        Enumeration<NetworkInterface> all;
        try{all=NetworkInterface.getNetworkInterfaces();}
        catch(SocketException | RuntimeException e){return;}
        if(all==null)return;
        for(NetworkInterface nic:Collections.list(all)){
            String name=nic.getName();
            int index=nic.getIndex();
            // Some devices expose addresses but restrict flag ioctls or masks.
            // Do not throw away the address because a flag query was denied.
            try{
                if(!nic.isUp() || nic.isLoopback() || nic.isPointToPoint())continue;
            }catch(SocketException | SecurityException ignored){}
            try{
                for(InterfaceAddress addr:nic.getInterfaceAddresses())
                    record(links,name,index,addr.getAddress(),addr.getNetworkPrefixLength());
            }catch(RuntimeException ignored){}
            try{
                for(InetAddress addr:Collections.list(nic.getInetAddresses()))
                    record(links,name,index,addr,0);
            }catch(RuntimeException ignored){}
        }
    }

    // A true uplink here needs both the exact local address and a different
    // IPv4 next hop on the active network. Internet flags, managed-network
    // membership and IPv6 default routes alone do not establish that.
    private boolean activeUplink(String ip){
        Network active=cm.getActiveNetwork();
        if(active==null)return false;
        LinkProperties lp=cm.getLinkProperties(active);
        if(lp==null)return false;
        boolean owns=false;
        for(LinkAddress addr:lp.getLinkAddresses())
            if(ip.equals(addr.getAddress().getHostAddress())){owns=true;break;}
        if(!owns)return false;
        for(RouteInfo route:lp.getRoutes()){
            InetAddress next=route.getGateway();
            if(route.isDefaultRoute() && next instanceof Inet4Address &&
                !next.isAnyLocalAddress() && !ip.equals(next.getHostAddress()))return true;
        }
        return false;
    }
    private HotspotPolicy.Selection manual(HotspotPolicy p){
        HotspotPolicy.Link info=HotspotProbe.interfaceAt(p.pinned);
        boolean vpn=vpnAddresses.contains(p.pinned);
        HotspotPolicy.Selection result=p.manual(info,vpn,!vpn && activeUplink(p.pinned));
        String label=info==null?"网卡信息不可见":info.name;
        String scope=result.link==null?"":"/"+result.link.prefix;
        Vpn.shareDiagnostics="Android API "+Build.VERSION.SDK_INT+"  /  手动绑定"+
            "\n"+label+"  "+p.pinned+scope+"  ·  名单 "+p.clients.size()+" 台";
        return result;
    }

    @SuppressWarnings("deprecation")
    private HotspotPolicy.Selection discover(HotspotPolicy policy){
        HashSet<String> used=new HashSet<>(vpnAddresses);
        HashSet<String> localWifi=new HashSet<>();
        LinkedHashMap<String,HotspotPolicy.Link> links=new LinkedHashMap<>();
        for(Network n:cm.getAllNetworks()){
            LinkProperties lp=cm.getLinkProperties(n);
            if(lp==null)continue;
            String name=lp.getInterfaceName();
            boolean reported=wifiAP!=null && wifiAP.contains(name);
            if(name!=null && downstream(cm.getNetworkCapabilities(n),lp,reported)){
                localWifi.add(name);
                for(LinkAddress a:lp.getLinkAddresses())
                    record(links,name,0,a.getAddress(),a.getPrefixLength());
            }else{
                used.add(name);
                for(LinkAddress addr:lp.getLinkAddresses())used.add(addr.getAddress().getHostAddress());
            }
        }
        readInterfaces(links);
        Set<String> confirmed=wifiAP;
        if(Build.VERSION.SDK_INT>=36 && confirmed==null)confirmed=Collections.emptySet();
        if(!localWifi.isEmpty()){
            HashSet<String> names=new HashSet<>(localWifi);
            if(confirmed!=null)names.addAll(confirmed);
            confirmed=names;
        }
        String via="";
        if(policy.pinned.isEmpty() && !policy.clients.isEmpty())
            via=HotspotProbe.routeTo(policy.clients.iterator().next());
        HotspotPolicy.Selection result=policy.select(links.values(),used,confirmed,via);

        // Diagnostics stay on this page. No SSID, public IP, credentials or profile.
        StringBuilder diag=new StringBuilder("Android API ").append(Build.VERSION.SDK_INT).append("  /  ");
        if(confirmed==null)diag.append("网卡识别");
        else if(!confirmed.isEmpty())diag.append("系统接口 ").append(String.join(", ",confirmed));
        else if(reportFailed)diag.append("系统接口查询受限");
        else if(wifiAP==null)diag.append("系统暂未报告接口");
        else diag.append("系统热点名单为空");
        int shown=0;
        for(HotspotPolicy.Link link:links.values()){
            if(used.contains(link.name) || used.contains(link.ip) || link.blockedType())continue;
            if(++shown>5){diag.append("\n…");break;}
            diag.append("\n").append(link.name).append("  ").append(link.ip);
            if(link.prefix>0)diag.append('/').append(link.prefix);
            else diag.append("  掩码未知");
            if(link.ip.equals(via))diag.append("  设备回程");
        }
        if(shown==0)diag.append("\n未列出可用的本地 IPv4");
        if(!via.isEmpty() && !used.contains(via) && shown==0)diag.append("，回程 ").append(via);
        if(result.link!=null && result.link.restricted)diag.append("\n仅允许设备名单内的地址，逐次核实本机绑定");
        Vpn.shareDiagnostics=diag.toString();
        return result;
    }

    private synchronized void tick(){
        if(closed)return;
        long delay=2500;
        try {
            HotspotPolicy policy=settings.read();
            if(!policy.sharing){
                lastCandidate="";
                disable("共享已关闭");
                stopCallback();
                return;
            }
            if(Vpn.state()!=Vpn.ACTIVE){
                disable("等待 VPN 连接");
                again(600);
                return;
            }
            if(policy.direct()){
                if(unregister!=null || reportFailed)stopCallback();
            }else if(Build.VERSION.SDK_INT>=36 && unregister==null && !reportFailed){
                try{unregister=Api36.register(this,++registration);}
                catch(RuntimeException | LinkageError ex){reportFailed=true;}
            }
            HotspotPolicy.Selection chosen=policy.direct()?manual(policy):discover(policy);
            if(chosen.link==null){
                lastCandidate="";
                disable(chosen.message);
            }else{
                String value=policy.command(chosen.link);
                String endpoint=chosen.link.ip+":"+policy.port;
                if(!lastCandidate.equals(value)){
                    disable("正在核实 "+endpoint);
                    lastCandidate=value;
                    if(!policy.direct()){again(550);return;}
                }
                int code=lease.update(policy,chosen.link);
                switch(code){
                    case 1: Vpn.shareStatus=endpoint+"  ·  已监听  ·  "+
                        (chosen.link.restricted?(policy.pinned.isEmpty()?"名单核验":"手动绑定"):chosen.link.name)+
                        (policy.clients.isEmpty()?"  ·  热点子网":"  ·  限 "+policy.clients.size()+" 台");break;
                    case 0: Vpn.shareStatus="正在等待内核";break;
                    case -1: Vpn.shareStatus="共享参数无效，请重新保存";break;
                    case -2: Vpn.shareStatus="端口 "+policy.port+" 已占用，请改端口";break;
                    case -3: Vpn.shareStatus="手机无法绑定 "+endpoint+"，请核对热点网关";break;
                    case -4: Vpn.shareStatus="系统拒绝监听 "+endpoint+"，请检查本地网络权限";break;
                    default: Vpn.shareStatus="无法监听 "+endpoint+"，正在重试";
                }
            }
        } catch(RuntimeException ex){
            lastCandidate="";
            Vpn.shareDiagnostics="Android API "+Build.VERSION.SDK_INT+"  /  "+ex.getClass().getSimpleName();
            disable("无法核实上行网络，已暂停共享");
        }
        again(delay);
    }
}
