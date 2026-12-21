package net.sbx.rust;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.VpnService;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

final class AppPrefs {
    private final SharedPreferences prefs;
    private final String self;
    AppPrefs(Context context) {
        prefs=context.getSharedPreferences("apps_v1",Context.MODE_PRIVATE);
        self=context.getPackageName();
    }
    int mode() { return prefs.getInt("mode",AppPolicy.ALL); }
    Set<String> selected(int mode) {
        return new HashSet<>(prefs.getStringSet("packages_"+mode,Collections.emptySet()));
    }
    AppPolicy policy() {
        int m=mode();
        return new AppPolicy(m,selected(m),self);
    }
    boolean save(int mode, Set<String> only, Set<String> bypass) {
        new AppPolicy(mode,mode==AppPolicy.ONLY?only:bypass,self);
        return prefs.edit().putInt("mode",mode)
            .putStringSet("packages_1",new HashSet<>(only))
            .putStringSet("packages_2",new HashSet<>(bypass)).commit();
    }
    static String summary(AppPolicy policy) {
        switch(policy.mode) {
        case AppPolicy.ONLY: return "仅接管 "+policy.packages.size()+" 个应用";
        case AppPolicy.BYPASS: return "绕过 "+policy.packages.size()+" 个应用";
        default: return "全部应用";
        }
    }
    static void apply(Context c, VpnService.Builder b, AppPolicy policy) throws Exception {
        policy.configure(c.getPackageName(),new AppPolicy.Target(){
            public void verify(String name) throws Exception {
                ApplicationInfo info=c.getPackageManager().getApplicationInfo(name,0);
                if(info.uid==android.os.Process.myUid() || !info.enabled)
                    throw new PackageManager.NameNotFoundException(name);
            }
            public void allow(String name) throws Exception { b.addAllowedApplication(name); }
            public void exclude(String name) throws Exception { b.addDisallowedApplication(name); }
        });
    }
}
