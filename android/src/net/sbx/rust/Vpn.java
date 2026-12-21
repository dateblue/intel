package net.sbx.rust;
import android.app.*;
import android.content.*;
import android.os.Handler;
import android.os.SystemClock;
import android.net.*;
import android.os.ParcelFileDescriptor;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.*;
import java.net.*;

import org.json.*;

public final class Vpn extends VpnService {
    static { System.loadLibrary("sb_rust"); }
    static final int IDLE=0, STARTING=1, ACTIVE=2, STOPPING=3, FAILED=4;
    private static final VpnSession sessions=new VpnSession();
    private static volatile String error="";
    private static native boolean coreReady();
    private static native int checkCore(byte[] config,byte[] cwd,boolean v6);
    static volatile long connectedSince;
    static int state(){
        if(sessions.id()==0)return error.isEmpty()?IDLE:FAILED;
        if(sessions.stopping())return STOPPING;
        return connectedSince!=0?ACTIVE:STARTING;
    }
    static boolean busy(){return sessions.id()!=0;}
    static String message(){return error;}
    static void connect(Context c){
        long id=sessions.begin();
        if(id==0)return;
        error="";applied="";connectedSince=0;activeController=null;
        try{
            c.startForegroundService(new Intent(c,Vpn.class).setAction(START).putExtra(SESSION,id));
        }catch(RuntimeException e){
            error="系统拒绝启动 VPN，请检查授权";
            sessions.finish(id);
            throw e;
        }
    }
    static void disconnect(){ sessions.stop(sessions.id()); }
    public static final class StopReceiver extends BroadcastReceiver {
        @Override public void onReceive(Context c, Intent i){
            if(STOP.equals(i.getAction()))sessions.stop(i.getLongExtra(SESSION,0));
        }
    }
    static volatile String applied="";
    static volatile String activeController;
    static String controller(JSONObject config){
        JSONObject exp=config.optJSONObject("experimental");
        JSONObject api=exp==null?null:exp.optJSONObject("clash_api");
        if(api==null)return null;
        String address=api.optString("external_controller");
        return address.matches("127[.]0[.]0[.]1:[0-9]{1,5}")?address:null;
    }
    private static final String STOP="net.sbx.rust.STOP", START="net.sbx.rust.START", SESSION="session";
    static final class ProfileError extends IOException {
        ProfileError(String why){super(why);}
    }
    static JSONObject validate(byte[] data,File dir)throws Exception{
        JSONObject root=new JSONObject(new String(data,StandardCharsets.UTF_8));
        JSONArray in=root.getJSONArray("inbounds");JSONObject tun=null;
        for(int j=0;j<in.length();j++){
            JSONObject v=in.getJSONObject(j);
            if("tun".equals(v.optString("type")))tun=v;
        }
        if(tun==null)throw new ProfileError("配置缺少 Android TUN 入站");
        if(tun.optBoolean("auto_redirect") || tun.has("lan_dns_redirect"))
            throw new ProfileError("这是旁路由配置，请导入 Android 版 JSON");
        if(android.os.Build.VERSION.SDK_INT<33 && list(tun,"route_exclude_address").length()!=0)
            throw new ProfileError("路由排除功能需要 Android 13 或更高版本");
        JSONObject exp=root.optJSONObject("experimental");
        JSONObject api=exp==null?null:exp.optJSONObject("clash_api");
        if(api!=null && controller(root)==null)
            throw new ProfileError("Yacd 请使用 127.0.0.1 和本机端口");
        if(root.toString().contains("REPLACE_"))throw new ProfileError("示例中仍有未填写的节点参数");
        boolean v6=!"ipv4_only".equals(root.getJSONObject("dns").optString("strategy"));
        if(checkCore(data,dir.getCanonicalPath().getBytes(StandardCharsets.UTF_8),v6)!=0)
            throw new ProfileError("内核校验未通过，请检查节点、DNS 和分流规则");
        return root;
    }
    private static native int prepareCore();
    private static native int runCore(int fd,byte[] config,byte[] cwd,boolean v6);
    private static native void stopCore();
    private static native void networkChanged(int mask);
    static volatile int uplink;
    private static void publishLink(int mask) {
        networkChanged(mask);
        uplink=mask;
    }
    private volatile long owned;
    private volatile boolean done;
    private final Handler main=new Handler(android.os.Looper.getMainLooper());
    private boolean closing(){return done || owned!=sessions.id() || sessions.stopping();}
    private static int families(LinkProperties links){
        if(links==null)return 0;
        int mask=0;
        for(RouteInfo r:links.getRoutes()){
            if(!r.isDefaultRoute())continue;
            if(r.getDestination().getAddress() instanceof Inet6Address)mask|=2;
            else mask|=1;
        }
        int sources=0;
        for(LinkAddress a:links.getLinkAddresses())
            sources |= LinkFamily.source(a.getAddress(), a.getFlags());
        return LinkFamily.mask(mask,sources);
    }
    // The app UID is outside this VPN, so its default network is the uplink.
    private final ConnectivityManager.NetworkCallback upstream=new ConnectivityManager.NetworkCallback(){
        private Network selected;
        private String signature="";
        @Override public void onAvailable(Network n){
            if(!closing()){
                if(selected!=null && !n.equals(selected)) publishLink(0);
                selected=n;signature="";
            }
        }
        @Override public void onLinkPropertiesChanged(Network n,LinkProperties lp){
            if(closing()||!n.equals(selected))return;
            String key=n+"/"+lp.getInterfaceName()+"/"+lp.getLinkAddresses()+"/"+lp.getRoutes()+"/"+families(lp);
            if(!key.equals(signature)){
                signature=key;
                publishLink(families(lp));
            }
        }
        @Override public void onLost(Network n){
            if(!closing()&&n.equals(selected)){selected=null;publishLink(0);}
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
    private Notification notification(long id, boolean ready) {
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,Main.class)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP|Intent.FLAG_ACTIVITY_CLEAR_TOP),PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getBroadcast(this,(int)id,
            new Intent(this,StopReceiver.class).setAction(STOP).putExtra(SESSION,id),
            PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder bar=new Notification.Builder(this,"vpn")
            .setContentTitle("sb-rust").setContentText(ready?"VPN 已连接  ·  "+applied:"正在连接 VPN")
            .setSmallIcon(R.drawable.ic_status).setColor(0xff008777)
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(new Notification.Action.Builder(android.graphics.drawable.Icon
                    .createWithResource(this,R.drawable.ic_status),"断开 VPN",stop).build());
        if(ready)bar.setWhen(System.currentTimeMillis()).setUsesChronometer(true);
        return bar.build();
    }
    private final Runnable awaitReady=new Runnable() {
        public void run(){
            if(closing() || owned==0)return;
            if(!coreReady()){main.postDelayed(this,200);return;}
            connectedSince=SystemClock.elapsedRealtime();
            try{getSystemService(NotificationManager.class).notify(5,notification(owned,true));}
            catch(SecurityException ignored){} // Notification permission is optional.
        }
    };
    @Override public int onStartCommand(Intent i,int flags,int startId){
        long id=i==null?0:i.getLongExtra(SESSION,0);
        if(i==null || !START.equals(i.getAction()) || !sessions.attach(id)){
            if(owned==0)stopSelfResult(startId);
            return START_NOT_STICKY;
        }
        owned=id;done=false;
        try{
            NotificationManager m=getSystemService(NotificationManager.class);
            m.createNotificationChannel(new NotificationChannel("vpn","sb-rust",NotificationManager.IMPORTANCE_LOW));
            startForeground(5,notification(id,false));
            new Thread(()->serve(id),"sb-vpn").start();
            main.post(awaitReady);
        }catch(RuntimeException e){
            finishRun(id,"无法启动前台 VPN 服务，请检查系统权限");
        }
        return START_NOT_STICKY;
    }
    private void finishRun(long id,String failure){
        if(owned!=id || sessions.id()!=id)return;
        main.removeCallbacks(awaitReady);
        error=sessions.stopping()?"":failure;
        done=true;connectedSince=0;activeController=null;applied="";uplink=0;
        stopForeground(STOP_FOREGROUND_REMOVE);
        owned=0;
        sessions.finish(id);
        stopSelf();
    }
    private void serve(long id){
        ConnectivityManager cm=getSystemService(ConnectivityManager.class);
        boolean watching=false;
        String failure="";
        try{
            if(closing())return;
            File file=new File(getFilesDir(),"config.json");
            if(!file.isFile() || file.length()>4194304)throw new ProfileError("请重新导入 Android 配置文件");
            byte[] data=Files.readAllBytes(file.toPath());
            JSONObject root=validate(data,getFilesDir());
            if(closing())return;
            JSONArray inbound=root.getJSONArray("inbounds");
            JSONObject tun=null;
            for(int i=0;i<inbound.length();i++){
                JSONObject v=inbound.getJSONObject(i);
                if("tun".equals(v.getString("type")))tun=v;
            }
            if(tun==null)throw new IOException();
            AppPolicy policy=new AppPrefs(this).policy();
            Builder b=new Builder().setSession("sb-rust").setMtu(tun.optInt("mtu",1500));
            AppPrefs.apply(this,b,policy);
            applied=AppPrefs.summary(policy);
            activeController=controller(root);
            if(closing())return;
            Network n=cm.getActiveNetwork();
            publishLink(n==null?0:families(cm.getLinkProperties(n)));
            cm.registerDefaultNetworkCallback(upstream);
            watching=true;
            boolean v6=!"ipv4_only".equals(root.getJSONObject("dns").optString("strategy"));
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
            if(closing())return;
            byte[] directory=getFilesDir().getCanonicalPath().getBytes(StandardCharsets.UTF_8);
            // The native driver duplicates this FD. Closing it from the UI before
            // that duplication is unsafe. This worker owns it until runCore returns.
            try(ParcelFileDescriptor fd=b.establish()){
                if(fd==null)throw new ProfileError("VPN 授权已失效，请重新授权");
                if(closing())return;
                int descriptor=fd.getFd();
                if(prepareCore()!=0)throw new ProfileError("上一次连接仍在退出，请稍后重试");
                sessions.prepared(id,Vpn::stopCore);
                int code=runCore(descriptor,data,directory,has6);
                if(code!=0)failure=code==-2
                    ?"规则集加载失败，请检查网络及 SRS 下载地址"
                    :"内核启动或运行失败，请检查端口、配置和网络";
            }
        }catch(ProfileError e){failure=e.getMessage();}
        catch(IllegalArgumentException e){failure="请检查应用名单、TUN 地址和路由设置";}
        catch(android.content.pm.PackageManager.NameNotFoundException e){
            failure="名单中有应用已卸载、停用或不可见，请移除后再连接";
        }catch(SecurityException e){failure="VPN 未获授权，请检查系统 VPN 和应用权限";}
        catch(Exception e){failure="VPN 建立失败，请检查配置及系统授权";}
        finally{
            done=true;
            if(watching)try{cm.unregisterNetworkCallback(upstream);}catch(RuntimeException ignored){}
            final String result=failure;
            main.post(()->finishRun(id,result));
        }
    }
    // onRevoke can be called by the system on a binder thread.
    @Override public void onRevoke(){sessions.stop(owned);}
    @Override public void onDestroy(){
        sessions.stop(owned);
        main.removeCallbacks(awaitReady);
        super.onDestroy();
    }
}
