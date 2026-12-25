package net.sbx.rust;

import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.TetheringInterface;
import android.net.TetheringManager;
import android.os.Build;
import android.os.Handler;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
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
    private final Runnable scan=this::tick;
    private boolean closed;
    private Runnable unregister;
    private Set<String> wifiAP;
    private String lastCandidate="";
    private boolean requested;
    private boolean waitingCallback;
    private static final byte[] OFF={'-'};

    HotspotMonitor(Vpn service,Handler handler){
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
        if(requested){Vpn.updateHotspot(OFF);requested=false;}
        Vpn.shareStatus=reason;
    }
    private synchronized void onInterfaces(Set<String> names){
        if(closed || unregister==null)return;
        if(!names.equals(wifiAP)){
            wifiAP=names;
            waitingCallback=false;
            lastCandidate="";
            disable("正在检查热点");
            again(0);
        }
    }
    private void stopCallback(){
        if(unregister!=null)try{unregister.run();}catch(RuntimeException ignored){}
        unregister=null;wifiAP=null;waitingCallback=false;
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
        static Runnable register(HotspotMonitor target){
            TetheringManager tm=target.service.getSystemService(TetheringManager.class);
            if(tm==null)throw new IllegalStateException();
            TetheringManager.TetheringEventCallback cb=new TetheringManager.TetheringEventCallback(){
                @Override public void onTetheredInterfacesChanged(Set<TetheringInterface> interfaces){
                    HashSet<String> names=new HashSet<>();
                    for(TetheringInterface item:interfaces)
                        if(item.getType()==TetheringManager.TETHERING_WIFI)names.add(item.getInterface());
                    target.onInterfaces(names);
                }
            };
            tm.registerTetheringEventCallback(target.handler::post,cb);
            return ()->tm.unregisterTetheringEventCallback(cb);
        }
    }

    @SuppressWarnings("deprecation")
    private HotspotPolicy.Selection discover(HotspotPolicy policy)throws SocketException {
        HashSet<String> used=new HashSet<>();
        // Ignore every Android-managed upstream, VPN, Wi-Fi STA and cellular address.
        for(Network n:cm.getAllNetworks()){
            LinkProperties lp=cm.getLinkProperties(n);
            if(lp==null)continue;
            used.add(lp.getInterfaceName());
            for(LinkAddress addr:lp.getLinkAddresses())used.add(addr.getAddress().getHostAddress());
        }
        ArrayList<HotspotPolicy.Link> links=new ArrayList<>();
        Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();
        if(all!=null)for(NetworkInterface nic:Collections.list(all)){
            if(used.contains(nic.getName()) || (wifiAP!=null && !wifiAP.contains(nic.getName())))continue;
            try{
                if(!nic.isUp() || nic.isLoopback() || nic.isPointToPoint())continue;
                for(InterfaceAddress addr:nic.getInterfaceAddresses()){
                    if(addr.getAddress() instanceof Inet4Address)
                        links.add(new HotspotPolicy.Link(nic.getName(),nic.getIndex(),
                            addr.getAddress().getHostAddress(),addr.getNetworkPrefixLength()));
                }
            }catch(SocketException ignored){/* Disappeared during enumeration. */}
        }
        return policy.select(links,used,wifiAP);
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
            if(Build.VERSION.SDK_INT>=36 && unregister==null){
                waitingCallback=true;
                unregister=Api36.register(this);
            }
            if(waitingCallback){disable("等待系统报告热点接口");again(2500);return;}
            HotspotPolicy.Selection chosen=discover(policy);
            if(chosen.link==null){
                lastCandidate="";
                disable(chosen.message);
            }else{
                String value=policy.command(chosen.link);
                String endpoint=chosen.link.ip+":"+policy.port;
                if(!lastCandidate.equals(value)){
                    disable("正在核实 "+endpoint);
                    lastCandidate=value;
                    delay=550;
                }else{
                    requested=true;
                    int code=Vpn.updateHotspot(value.getBytes(StandardCharsets.US_ASCII));
                    switch(code){
                        case 1: Vpn.shareStatus=endpoint+"  ·  "+chosen.link.name+
                            (policy.clients.isEmpty()?"  ·  热点子网":"  ·  限 "+policy.clients.size()+" 台");break;
                        case 0: Vpn.shareStatus="正在等待内核";break;
                        case -1: Vpn.shareStatus="共享参数无效，请重新保存";break;
                        case -2: Vpn.shareStatus="端口 "+policy.port+" 已占用，请改端口";break;
                        case -3: Vpn.shareStatus="热点地址已变化，正在重新检测";break;
                        case -4: Vpn.shareStatus="系统拒绝监听，请检查本地网络权限";break;
                        default: Vpn.shareStatus="无法监听 "+endpoint+"，正在重试";
                    }
                }
            }
        } catch(RuntimeException | SocketException ex){
            lastCandidate="";
            disable("无法读取热点接口，已暂停共享");
        }
        again(delay);
    }
}
