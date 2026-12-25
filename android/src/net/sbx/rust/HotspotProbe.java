package net.sbx.rust;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;

/** No HTTP, DNS, scanning or packets. Both operations use numeric local socket state. */
final class HotspotProbe {
    private HotspotProbe(){}
    static boolean local(String ip){
        if(!HotspotPolicy.isPrivate(ip))return false;
        try(Socket socket=new Socket(Proxy.NO_PROXY)){
            socket.bind(new InetSocketAddress(InetAddress.getByName(ip),0));
            return socket.isBound();
        }catch(IOException | SecurityException e){return false;}
    }
    // Ask the kernel which source it would select for a user-supplied client.
    // A VPN or a cellular route is possible, so the result is only a hint.
    static String routeTo(String client){
        if(!HotspotPolicy.isPrivate(client))return "";
        try(DatagramSocket socket=new DatagramSocket(null)){
            socket.connect(new InetSocketAddress(InetAddress.getByName(client),9));
            String ip=socket.getLocalAddress().getHostAddress();
            return HotspotPolicy.isPrivate(ip)?ip:"";
        }catch(IOException | SecurityException e){return "";}
    }
}
