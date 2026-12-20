package net.sbx.rust;
import android.app.*;
import android.content.Intent;
import android.net.*;
import android.os.ParcelFileDescriptor;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.*;
import java.net.*;
import java.util.zip.*;
import org.json.*;

public final class Vpn extends VpnService {
    static { System.loadLibrary("sb_rust"); }
    static volatile String status="未运行";
    private static native int prepareCore();
    private static native int runCore(int fd,byte[] config,byte[] cwd,boolean v6);
    private static native void stopCore();
    private static native void networkChanged(int mask);
    private volatile boolean closing=false;
    private static int families(LinkProperties links){
        if(links==null)return 0;
        int mask=0;
        for(RouteInfo r:links.getRoutes()){
            if(!r.isDefaultRoute())continue;
            if(r.getDestination().getAddress() instanceof Inet6Address)mask|=2;
            else mask|=1;
        }
        return mask;
    }
    // The app UID is outside this VPN, so its default network is the uplink.
    private final ConnectivityManager.NetworkCallback upstream=new ConnectivityManager.NetworkCallback(){
        private Network selected;
        private String signature="";
        @Override public void onAvailable(Network n){
            if(!closing){selected=n;signature="";networkChanged(0);}
        }
        @Override public void onLinkPropertiesChanged(Network n,LinkProperties lp){
            if(closing||!n.equals(selected))return;
            String key=lp.getInterfaceName()+"/"+lp.getLinkAddresses()+"/"+families(lp);
            if(!key.equals(signature)){
                signature=key;
                networkChanged(families(lp));
            }
        }
        @Override public void onLost(Network n){
            if(!closing&&n.equals(selected)){selected=null;networkChanged(0);}
        }
    };
    private static JSONArray list(JSONObject t,String field)throws JSONException{
        if(t.isNull(field))return new JSONArray();
        JSONArray items=t.optJSONArray(field);
        return items==null?new JSONArray().put(t.getString(field)):items;
    }
    private static void routes(Builder b,JSONObject tun,boolean has6)throws Exception{
        JSONArray inc=list(tun,"route_address");
        JSONArray exc=list(tun,"route_exclude_address");
        if(inc.length()==0){
            b.addRoute("0.0.0.0",0);
            if(has6)b.addRoute("::",0);
        }
        for(JSONArray set:new JSONArray[]{inc,exc}){
            for(int i=0;i<set.length();i++){
                String[] p=set.getString(i).split("/",-1);
                if(p.length!=2||!p[0].matches("[0-9A-Fa-f.:]+"))throw new IOException("invalid route");
                InetAddress addr=InetAddress.getByName(p[0]);
                if(addr instanceof Inet6Address&&!has6)continue;
                int prefix=Integer.parseInt(p[1]);
                if(set==inc)b.addRoute(addr,prefix);
                else if(android.os.Build.VERSION.SDK_INT>=33)b.excludeRoute(new IpPrefix(addr,prefix));
                else throw new IOException("route exclusions require Android 13");
            }
        }
    }
    private Thread worker;
    @Override public int onStartCommand(Intent i,int flags,int id){
        if(worker!=null)return START_NOT_STICKY;
        NotificationManager m=getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel("vpn","SB Rust",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,Main.class),PendingIntent.FLAG_IMMUTABLE);
        startForeground(5,new Notification.Builder(this,"vpn").setContentTitle("SB Rust R2.1").setContentText("VPN 服务")
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentIntent(open).setOngoing(true).build());
        status="准备 VPN";worker=new Thread(this::serve,"sb-vpn");worker.start();return START_NOT_STICKY;
    }
    private void unpack() throws Exception{
        File root=new File(getFilesDir(),"yacd");
        try(ZipInputStream zip=new ZipInputStream(getAssets().open("yacd.zip"))){
            String prefix=root.getCanonicalPath()+File.separator;ZipEntry entry;
            while((entry=zip.getNextEntry())!=null){
                File dst=new File(root,entry.getName());
                if(!dst.getCanonicalPath().startsWith(prefix))throw new IOException("invalid asset");
                if(entry.isDirectory()){dst.mkdirs();continue;}
                dst.getParentFile().mkdirs();Files.copy(zip,dst.toPath(),StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }
    private void serve(){
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        boolean watching=false;
        try{
            unpack();
            byte[] data=Files.readAllBytes(new File(getFilesDir(),"config.json").toPath());
            JSONObject root=new JSONObject(new String(data,StandardCharsets.UTF_8));
            JSONArray inbound=root.getJSONArray("inbounds");
            JSONObject tun=null;
            for(int i=0;i<inbound.length();i++){
                JSONObject v=inbound.getJSONObject(i);
                if("tun".equals(v.getString("type")))tun=v;
            }
            if(tun==null)throw new IOException();
            Network n=cm.getActiveNetwork();
            networkChanged(n==null?0:families(cm.getLinkProperties(n)));
            cm.registerDefaultNetworkCallback(upstream);
            watching=true;
            boolean v6=!"ipv4_only".equals(root.getJSONObject("dns").optString("strategy"));
            Builder b=new Builder().setSession("SB Rust R2.1").setMtu(tun.optInt("mtu",1500));
            // Exclude only this dedicated VPN process's UID to prevent tunnel recursion.
            b.addDisallowedApplication(getPackageName());
            JSONArray addrs=list(tun,"address");boolean has6=false;
            JSONArray dns=list(tun,"dns_address");boolean derive=dns.length()==0;
            if(derive)dns=new JSONArray();
            for(int i=0;i<addrs.length();i++){
                String[] parts=addrs.getString(i).split("/");
                boolean ipv6=parts[0].contains(":");
                if(ipv6&&!v6)continue;
                b.addAddress(parts[0],Integer.parseInt(parts[1]));has6|=ipv6;
                if(derive){
                    if(!parts[0].matches("[0-9a-fA-F.:]+"))throw new IOException("invalid numeric address");
                    byte[] raw=InetAddress.getByName(parts[0]).getAddress();
                    for(int j=raw.length-1;j>=0;j--){if(++raw[j]!=0)break;}
                    dns.put(InetAddress.getByAddress(raw).getHostAddress());
                }
            }
            routes(b,tun,has6);
            for(int i=0;i<dns.length();i++){
                String ip=dns.getString(i);
                if(!ip.matches("[0-9A-Fa-f.:]+"))throw new IOException("invalid DNS address");
                if(!ip.contains(":")||has6)b.addDnsServer(ip);
            }
            if(closing)return;
            try(ParcelFileDescriptor fd=b.establish()){
                if(fd==null||prepareCore()!=0)throw new IOException();
                if(closing)stopCore();
                status="VPN 已建立，内核启动中或运行中";
                int code=runCore(fd.getFd(),data,getFilesDir().getCanonicalPath().getBytes(StandardCharsets.UTF_8),has6);
                status=code==0?"已停止":"内核启动或运行失败，请检查 R2.1 配置";
            }
        }catch(Exception e){status="VPN 建立失败，请检查系统授权和配置";}
        finally{
            closing=true;
            if(watching)try{cm.unregisterNetworkCallback(upstream);}catch(IllegalArgumentException ignored){}
            stopSelf();
        }
    }
    @Override public void onRevoke(){closing=true;stopCore();stopSelf();}
    @Override public void onDestroy(){closing=true;stopCore();stopForeground(STOP_FOREGROUND_REMOVE);super.onDestroy();}
}
