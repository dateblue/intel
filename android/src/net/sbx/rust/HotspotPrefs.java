package net.sbx.rust;
import android.content.Context;
import android.content.SharedPreferences;

final class HotspotPrefs {
    final SharedPreferences prefs;
    HotspotPrefs(Context context){
        prefs=context.getSharedPreferences("hotspot_v1",Context.MODE_PRIVATE);
    }
    HotspotPolicy read(){
        return new HotspotPolicy(prefs.getBoolean("lan",false),prefs.getBoolean("hotspot",false),
            prefs.getInt("port",HotspotPolicy.DEFAULT_PORT),prefs.getString("address",""),
            prefs.getString("clients",""));
    }
    void save(HotspotPolicy policy){
        prefs.edit().putBoolean("lan",policy.lan).putBoolean("hotspot",policy.sharing)
            .putInt("port",policy.port).putString("address",policy.pinned)
            .putString("clients",policy.clientList()).apply();
    }
    String summary(){
        if(!prefs.getBoolean("lan",false) || !prefs.getBoolean("hotspot",false))return "已关闭";
        if(Vpn.state()!=Vpn.ACTIVE)return "已启用，等待 VPN 连接";
        return Vpn.shareStatus;
    }
}
