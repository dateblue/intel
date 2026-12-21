package net.sbx.rust;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/** The OS uses one UID list per VPN. Never mix allow and deny calls. */
final class AppPolicy {
    static final int ALL=0, ONLY=1, BYPASS=2;
    final int mode;
    final Set<String> packages;

    AppPolicy(int mode, Set<String> choices, String self) {
        if (mode<ALL || mode>BYPASS) throw new IllegalArgumentException("请重新设置应用分流");
        TreeSet<String> clean = new TreeSet<>();
        if (mode!=ALL) {
            for (String item:choices) {
                if (item==null || item.isEmpty() || item.equals(self)) {
                    throw new IllegalArgumentException("不能选择 sb-rust 自身");
                }
                clean.add(item);
            }
        }
        if (mode==ONLY && clean.isEmpty()) {
            throw new IllegalArgumentException("请至少选中一个应用");
        }
        packages=Collections.unmodifiableSet(clean);
        this.mode=mode;
    }

    interface Target {
        void verify(String name) throws Exception;
        void allow(String name) throws Exception;
        void exclude(String name) throws Exception;
    }

    void configure(String self, Target target) throws Exception {
        // Resolve the entire selection before touching the Builder. If an app
        // disappears we must not silently turn an empty allowlist into ALL.
        for (String name:packages) target.verify(name);
        if (mode==ONLY) {
            for (String name:packages) target.allow(name);
        } else {
            target.exclude(self);
            for (String name:packages) target.exclude(name);
        }
    }
}
