package net.sbx.rust;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.os.Build;
import android.os.Handler;
import android.system.ErrnoException;
import android.system.OsConstants;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.TreeSet;

// All snapshots are scoped to ONE non-VPN Network. A second radio (e.g. 5G
// kept online during Wi-Fi) must never contribute its IPv6 address to Wi-Fi.
final class Monitor extends ConnectivityManager.NetworkCallback {
    interface Sink { void update(LinkFamily.View view,boolean changed); }
    private final ConnectivityManager cm;
    private final Handler worker;
    private final Sink sink;
    private static final class State {
        NetworkCapabilities caps;
        LinkProperties links;
        final LinkFamily.V6Evidence v6 = new LinkFamily.V6Evidence();
    }
    private final HashMap<Network,State> paths=new HashMap<>();
    private Network best,preferred,current;
    private String hint="", signature="";
    private int step;
    private volatile boolean closed;
    private boolean registered,hasDefault;
    private volatile boolean modern;
    private static final int[] DELAY={850,3500,12000,45000,120000};
    Monitor(ConnectivityManager cm,Handler worker,Sink sink) {
        this.cm=cm;this.worker=worker;this.sink=sink;
    }
    void start() {
        NetworkRequest physical=new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
        if(Build.VERSION.SDK_INT>=31) {
            modern=true;
            try {
                cm.registerBestMatchingNetworkCallback(physical,this,worker);
                registered=true;
            } catch(RuntimeException unsupported) { modern=false; }
        }
        if(!registered) {
            // Older releases report all matching networks. Use the app's
            // default as a tie-breaker, never as a source of TUN addresses.
            try {
                cm.registerNetworkCallback(physical,this,worker);
                registered=true;
                cm.registerDefaultNetworkCallback(defaults,worker);
                hasDefault=true;
            } catch(RuntimeException unavailable) {
                // Link observation is optional. A vendor callback restriction
                // must not prevent VPN startup or force an IP family.
                if(!registered) {
                    worker.post(()->{
                        if(!closed)sink.update(new LinkFamily.View("",0,0,0,false),false);
                    });
                    return;
                }
            }
        }
        worker.post(()->{if(!closed && current==null)schedule(300);});
    }
    void close() {
        closed=true;
        worker.removeCallbacks(inspect);
        if(registered)try{cm.unregisterNetworkCallback(this);}catch(RuntimeException ignored){}
        if(hasDefault)try{cm.unregisterNetworkCallback(defaults);}catch(RuntimeException ignored){}
    }
    private final ConnectivityManager.NetworkCallback defaults=new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network n) {
            preferred=n;hint="";schedule(80);
        }
        @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities cap) {
            if(n.equals(preferred)){hint=transport(cap);schedule(80);}
        }
        @Override public void onLost(Network n) {
            if(n.equals(preferred)){preferred=null;hint="";schedule(80);}
        }
    };
    @Override public void onAvailable(Network n) {
        if(closed)return;
        if(modern){paths.clear();best=n;}
        paths.put(n,new State());
        step=0;schedule(70);
    }
    @Override public void onCapabilitiesChanged(Network n,NetworkCapabilities cap) {
        State s=paths.get(n);
        if(closed || s==null)return;
        boolean refresh=s.caps==null || !transport(cap).equals(transport(s.caps))
            || valid(cap)!=valid(s.caps);
        s.caps=cap;
        if(refresh){step=0;schedule(70);}
    }
    @Override public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
        State s=paths.get(n);
        if(closed || s==null)return;
        s.links=lp;step=0;schedule(70);
    }
    @Override public void onLost(Network n) {
        if(closed)return;
        paths.remove(n);
        if(n.equals(best))best=null;
        if(n.equals(current))lost();
        step=0;schedule(90);
    }
    private void lost() {
        current=null;signature="";
        sink.update(new LinkFamily.View("",0,0,0,true),true);
    }
    private static String transport(NetworkCapabilities cap) {
        if(cap==null)return "";
        if(cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))return "Wi-Fi";
        if(cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))return "移动网络";
        if(cap.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))return "以太网";
        return "";
    }
    private static boolean valid(NetworkCapabilities caps) {
        return caps!=null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }
    private static boolean physical(State s) {
        return s!=null && s.caps!=null &&
            !s.caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            s.caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
    }
    private Network choose() {
        if(modern)return physical(paths.get(best))?best:null;
        if(physical(paths.get(preferred)))return preferred;
        Network match=null;int score=-1;
        for(Network n:paths.keySet()) {
            State s=paths.get(n);
            if(!physical(s))continue;
            if(!hint.isEmpty() && !hint.equals(transport(s.caps)))continue;
            int value=valid(s.caps)?1:0;
            if(value>score){match=n;score=value;}
            else if(value==score)match=null;
        }
        return match;
    }
    // UDP connect selects an interface-local source, without sending a packet.
    // A numeric destination requires neither DNS nor an external test service.
    private static final int UNROUTABLE=-1;
    private static int local(Network n,String literal) {
        try(DatagramSocket socket=new DatagramSocket()) {
            n.bindSocket(socket);
            socket.connect(new InetSocketAddress(InetAddress.getByName(literal),443));
            return LinkFamily.source(socket.getLocalAddress(),0);
        } catch(IOException e) {
            for(Throwable cause=e;cause!=null;cause=cause.getCause()) {
                if(cause instanceof ErrnoException) {
                    int errno=((ErrnoException)cause).errno;
                    if(errno==OsConstants.ENETUNREACH || errno==OsConstants.EADDRNOTAVAIL)
                        return UNROUTABLE;
                }
            }
            return 0;
        } catch(RuntimeException ignored) {return 0;}
    }
    private void schedule(long millis) {
        if(closed)return;
        worker.removeCallbacks(inspect);
        worker.postDelayed(inspect,millis);
    }
    private final Runnable inspect=this::inspectNow;
    private void inspectNow() {
        if(closed)return;
        Network n=choose();
        if(n==null) {
            if(current!=null)lost();
            sink.update(new LinkFamily.View("",0,0,0,step<2),false);
            retry(true);return;
        }
        State s=paths.get(n);
        LinkProperties lp=s.links;
        // Only refresh in a deferred worker task. Never replace a callback
        // snapshot with a null synchronous read from inside the callback.
        if(step>0 || lp==null) {
            try {
                LinkProperties fresh=cm.getLinkProperties(n);
                if(fresh!=null){lp=fresh;s.links=fresh;}
            } catch(RuntimeException ignored){}
        }
        int routes=0,sources=0;
        TreeSet<String> addresses=new TreeSet<>();
        if(lp!=null) {
            for(RouteInfo route:lp.getRoutes()) {
                if(!route.isDefaultRoute())continue;
                if(Build.VERSION.SDK_INT>=33 && route.getType()!=RouteInfo.RTN_UNICAST)continue;
                routes|=(route.getDestination().getAddress() instanceof Inet6Address)?2:1;
            }
            for(LinkAddress addr:lp.getLinkAddresses()) {
                int bit=LinkFamily.source(addr.getAddress(),addr.getFlags());
                sources|=bit;
                if(bit!=0)addresses.add(addr.getAddress().getHostAddress());
            }
        }
        int v4=(routes&sources&1)==0 ? local(n,"1.1.1.1") : 0;
        int v6=(routes&sources&2)==0 ? local(n,"2606:4700:4700::1111") : 0;
        int sockets=(v4==1?1:0) | (v6==2?2:0);
        boolean noV6 = s.v6.missing(routes, sources, v6 == UNROUTABLE,
                android.os.SystemClock.elapsedRealtime());
        routes = LinkFamily.effectiveRoutes(routes, sources, noV6);
        if(noV6) sources &= ~2;
        LinkFamily.View view=new LinkFamily.View(transport(s.caps),routes,sources,sockets,step<2);
        String key=(lp==null?"":lp.getInterfaceName())+"/"+addresses+"/"+view.policy;
        boolean changed=!n.equals(current) || !signature.equals(key);
        current=n;signature=key;
        if(closed)return;
        sink.update(view,changed);
        if(view.policy==0 || (view.policy!=3 && step<2))retry(view.policy==0);
    }
    private void retry(boolean ongoing) {
        if(step<DELAY.length)schedule(DELAY[step++]);
        else if(ongoing)schedule(DELAY[DELAY.length-1]);
    }
}
