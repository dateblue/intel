package net.sbx.rust;

import android.app.Activity;
import android.content.pm.*;
import android.content.res.ColorStateList;
import android.graphics.drawable.Drawable;
import android.util.LruCache;
import android.os.Bundle;
import android.text.*;
import android.view.*;
import android.widget.*;
import java.text.Collator;
import java.util.*;
import java.util.concurrent.*;

public final class FilterActivity extends Activity {
    private final ExecutorService loader=Executors.newSingleThreadExecutor();
    private final List<Entry> all=new ArrayList<>(), shown=new ArrayList<>();
    private Ui ui;
    private TextView help,count,save,empty,addBrowser;
    private Entry browser;
    private String defaultBrowser(PackageManager pm){
        try{
            android.content.Intent intent=new android.content.Intent(android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse("https://example.invalid/")).addCategory(android.content.Intent.CATEGORY_BROWSABLE);
            ResolveInfo r=pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
            if(r!=null && r.activityInfo!=null && !"android".equals(r.activityInfo.packageName))
                return r.activityInfo.packageName;
        }catch(RuntimeException ignored){}
        return "";
    }
    private final TextView[] tabs=new TextView[3];
    private CheckBox system;
    private EditText search;
    private Apps adapter;
    private int mode;
    private Set<String> only,bypass;
    private AppPrefs prefs;
    private boolean ready,loading;
    private final LruCache<String,Drawable.ConstantState> icons=new LruCache<>(36);
    private final Set<String> iconPending=new HashSet<>();
    private final Set<String> iconFailed=new HashSet<>();
    private ListView list;
    private String listError;
    private static final String[] LABELS={"全部应用","仅选中","绕过选中"};
    private static final String[] HINTS={
        "所有应用进入 VPN 后按 JSON 分流。sb-rust 自身始终绕过。",
        "仅选中的应用进入 VPN，仍按 JSON 分流。其他应用走系统网络。",
        "选中的应用直接走系统网络，其他应用进入 VPN 并按 JSON 分流。"
    };
    private static final class Entry {
        final String name,pkg,key;
        final boolean system,missing;
        Entry(String name,String pkg,boolean system,boolean missing) {
            this.name=name;this.pkg=pkg;this.system=system;this.missing=missing;
            key=(name+" "+pkg).toLowerCase(Locale.ROOT);
        }
    }
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        ui=new Ui(this);prefs=new AppPrefs(this);
        mode=prefs.mode();only=prefs.selected(1);bypass=prefs.selected(2);
        if(saved!=null) {
            mode=saved.getInt("mode",mode);
            only=new HashSet<>(saved.getStringArrayList("only"));
            bypass=new HashSet<>(saved.getStringArrayList("bypass"));
        }
        LinearLayout root=ui.root();
        LinearLayout heading=ui.row();ui.pad(heading,12,6);
        heading.addView(ui.button("取消",ui.bg,ui.sub,this::finish));
        TextView title=ui.label("应用分流",19,ui.text,true);title.setGravity(Gravity.CENTER);
        heading.addView(title,ui.stretch());
        save=ui.button("保存",ui.bg,ui.accent,this::saveSettings);
        heading.addView(save);ui.item(root,heading,0);
        LinearLayout top=ui.column();ui.pad(top,16,0);ui.item(root,top,0);
        LinearLayout modes=ui.row();modes.setBackground(ui.shape(ui.card,16));ui.pad(modes,4,4);
        for(int i=0;i<tabs.length;i++){
            final int which=i;
            tabs[i]=ui.button(LABELS[i],ui.card,ui.text,()->{mode=which;refresh();});
            tabs[i].setTextSize(14);
            tabs[i].setPadding(ui.dp(2),ui.dp(6),ui.dp(2),ui.dp(6));
            modes.addView(tabs[i],ui.stretch());
        }
        ui.item(top,modes,0);help=ui.label("",13,ui.sub,false);ui.item(top,help,10);
        addBrowser=ui.button("",ui.tint,ui.accent,()->{
            if(mode==1 && browser!=null){only.add(browser.pkg);refresh();}
        });
        addBrowser.setTextSize(13);ui.item(top,addBrowser,6);
        search=new EditText(this);
        search.setHint("搜索应用名或包名");search.setTextSize(15);search.setSingleLine();
        search.setTextColor(ui.text);search.setHintTextColor(ui.sub);
        search.setBackground(ui.shape(ui.card,14));ui.pad(search,14,12);
        search.setMinimumHeight(ui.dp(48));
        if(saved!=null)search.setText(saved.getString("q",""));
        ui.item(top,search,12);
        LinearLayout actions=ui.row();
        count=ui.label("",13,ui.accent,true);actions.addView(count,ui.stretch());
        system=new CheckBox(this);system.setText("系统应用");system.setTextColor(ui.sub);
        system.setTextSize(13);system.setMinHeight(ui.dp(48));
        system.setButtonTintList(ColorStateList.valueOf(ui.accent));
        if(saved!=null)system.setChecked(saved.getBoolean("system"));
        actions.addView(system);
        actions.addView(ui.button("清空",ui.bg,ui.sub,()->{
            if(mode!=AppPolicy.ALL){ chosen().clear(); refresh(); }
        }));ui.item(top,actions,2);
        FrameLayout pane=new FrameLayout(this);
        list=new ListView(this);list.setDivider(null);list.setClipToPadding(false);
        list.setPadding(ui.dp(16),0,ui.dp(16),ui.dp(12));
        adapter=new Apps();list.setAdapter(adapter);pane.addView(list);
        empty=ui.label("正在读取应用列表…",15,ui.sub,false);empty.setGravity(Gravity.CENTER);
        ui.pad(empty,24,20);pane.addView(empty);list.setEmptyView(empty);
        root.addView(pane,new LinearLayout.LayoutParams(-1,0,1));
        TextView foot=ui.label("名单仅保存在本机，同一 UID 的应用一起生效。修改后需重启 VPN。",12,ui.sub,false);
        ui.pad(foot,18,9);ui.item(root,foot,0);
        // Keep space for app rows when the keyboard is shown or the screen is short.
        root.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob)->{
            boolean shortView=b-t-v.getPaddingTop()-v.getPaddingBottom()<ui.dp(476);
            foot.setVisibility(shortView?View.GONE:View.VISIBLE);
            help.setVisibility(shortView && mode!=AppPolicy.ALL?View.GONE:View.VISIBLE);
        });
        system.setOnCheckedChangeListener((v,b)->refresh());
        search.addTextChangedListener(new TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int c,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){refresh();}
            public void afterTextChanged(Editable text){}
        });
        list.setOnItemClickListener((v,row,index,id)->{
            if(mode==AppPolicy.ALL)return;
            Entry item=shown.get(index);
            Set<String> set=chosen();
            if(!set.remove(item.pkg) && !item.missing)set.add(item.pkg);
            refresh();
        });
        refresh();
    }
    private void loadIfNeeded(){
        if(loading || ready || listError!=null)return;
        loading=true;
        final Set<String> savedPackages=new HashSet<>(only); savedPackages.addAll(bypass);
        loader.execute(()->load(savedPackages));
    }
    private void load(Set<String> missing){
        PackageManager pm=getPackageManager();
        ArrayList<Entry> entries=new ArrayList<>();
        try{
            for(ApplicationInfo app:pm.getInstalledApplications(0)){
                if(Thread.interrupted())return;
                if(!app.enabled || app.uid==android.os.Process.myUid())continue;
                String name=app.packageName;
                try{name=app.loadLabel(pm).toString();}catch(RuntimeException ignored){}
                entries.add(new Entry(name,app.packageName,(app.flags&ApplicationInfo.FLAG_SYSTEM)!=0,false));
                missing.remove(app.packageName);
            }
            String browserId=defaultBrowser(pm);
            Collator collator=Collator.getInstance();
            entries.sort((a,b)->collator.compare(a.name,b.name));
            for(String name:missing)entries.add(0,new Entry("不可用 · 点击移除",name,false,true));
            runOnUiThread(()->{
                if(isDestroyed()||isFinishing())return;
                for(Entry item:entries)if(!item.missing && item.pkg.equals(browserId))browser=item;
                all.addAll(entries);ready=true;refresh();
            });
        }catch(RuntimeException failure){
            runOnUiThread(()->{
                if(isDestroyed()||isFinishing())return;
                listError="无法读取应用列表，请检查系统权限后重试";refresh();
            });
        }
    }
    private Set<String> chosen() {return mode==1?only:bypass;}
    private void refresh(){
        if(mode<0||mode>2)mode=AppPolicy.ALL;
        boolean editing=mode!=AppPolicy.ALL;
        if(editing)loadIfNeeded();
        boolean offer=mode==1 && browser!=null && !only.contains(browser.pkg);
        addBrowser.setVisibility(offer?View.VISIBLE:View.GONE);
        if(offer)addBrowser.setText("外部链接也需浏览器代理 · 加入 "+browser.name);
        help.setText(mode==1? "新闻等应用可能用外部浏览器打开链接，请按需勾选实际使用的浏览器。":HINTS[mode]);search.setEnabled(editing);system.setEnabled(editing);
        for(int i=0;i<tabs.length;i++){
            TextView tab=tabs[i];
            tab.setSelected(mode==i);
            tab.setBackground(ui.shape(mode==i?ui.tint:ui.card,12));
            tab.setTextColor(mode==i?ui.accent:ui.sub);
        }
        shown.clear();
        String q=search.getText().toString().trim().toLowerCase(Locale.ROOT);
        Set<String> set=chosen();
        boolean unavailable=false;
        if(editing)for(Entry e:all){
            boolean selected=set.contains(e.pkg);
            if(e.missing && !selected)continue;
            if(e.missing)unavailable=true;
            if(!selected && e.system && !system.isChecked())continue;
            if(e.key.contains(q))shown.add(e);
        }
        count.setText(editing?"已选 "+set.size():"默认模式");
        boolean allow=!editing || (ready && !unavailable && (mode!=1 || !set.isEmpty()));
        save.setEnabled(allow); save.setAlpha(allow?1f:.38f);
        if(unavailable)help.setText("请先移除不可用的应用，再保存。");
        empty.setText(!editing?"选择上方「仅选中」或「绕过选中」\n即可配置应用名单"
            :listError!=null?listError:!ready?"正在读取应用列表…":"没有匹配项，试试显示系统应用");
        adapter.notifyDataSetChanged();
    }
    private void saveSettings() {
        try{
            if(!prefs.save(mode,only,bypass)){ toast("保存失败，请检查存储空间");return; }
            setResult(RESULT_OK);
            toast(Vpn.busy()?"已保存，请停止并重新启动 VPN":"应用分流已保存");
            finish();
        }catch(IllegalArgumentException e){toast(e.getMessage());}
    }
    private void toast(String msg){Toast.makeText(this,msg,Toast.LENGTH_LONG).show();}
    @Override protected void onSaveInstanceState(Bundle state){
        super.onSaveInstanceState(state);
        state.putInt("mode",mode);
        state.putStringArrayList("only",new ArrayList<>(only));
        state.putStringArrayList("bypass",new ArrayList<>(bypass));
        state.putBoolean("system",system.isChecked());state.putString("q",search.getText().toString());
    }
    @Override protected void onDestroy(){loader.shutdownNow();super.onDestroy();}
    private final class Holder {
        final TextView name,pkg;
        final ImageView icon;
        String bound;
        final CheckBox box;
        Holder(LinearLayout row){
            ui.pad(row,12,10);
            icon=new ImageView(FilterActivity.this);
            icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            row.addView(icon,ui.dp(38),ui.dp(38));ui.gap(row,12);
            LinearLayout cols=ui.column();
            name=ui.label("",15,ui.text,true);pkg=ui.label("",12,ui.sub,false);
            name.setSingleLine();name.setEllipsize(TextUtils.TruncateAt.END);
            pkg.setSingleLine();pkg.setEllipsize(TextUtils.TruncateAt.MIDDLE);
            cols.addView(name);cols.addView(pkg);row.addView(cols,ui.stretch());
            box=new CheckBox(FilterActivity.this);box.setClickable(false);box.setFocusable(false);
            box.setButtonTintList(ColorStateList.valueOf(ui.accent));row.addView(box);row.setTag(this);
        }
    }
    private void bindIcon(Holder h,Entry e){
        h.bound=e.pkg;
        Drawable.ConstantState cached=icons.get(e.pkg);
        if(cached!=null){h.icon.setImageDrawable(cached.newDrawable(getResources()));return;}
        h.icon.setImageResource(android.R.drawable.sym_def_app_icon);
        if(e.missing || iconFailed.contains(e.pkg) || !iconPending.add(e.pkg))return;
        // Only visible rows request icons. Recycled rows never show a stale image.
        loader.execute(()->{
            Drawable result=null;
            try{result=getPackageManager().getApplicationIcon(e.pkg);}
            catch(PackageManager.NameNotFoundException|RuntimeException ignored){}
            final Drawable icon=result;
            runOnUiThread(()->{
                if(isDestroyed()||isFinishing())return;
                iconPending.remove(e.pkg);
                if(icon==null){iconFailed.add(e.pkg);return;}
                Drawable.ConstantState state=icon.getConstantState();
                if(state!=null)icons.put(e.pkg,state);
                for(int i=0;i<list.getChildCount();i++){
                    Holder row=(Holder)list.getChildAt(i).getTag();
                    if(row!=null && e.pkg.equals(row.bound)){row.icon.setImageDrawable(icon);break;}
                }
            });
        });
    }
    private final class Apps extends BaseAdapter {
        public int getCount(){return shown.size();}
        public Entry getItem(int i){return shown.get(i);}
        public long getItemId(int i){return i;}
        public View getView(int pos,View convert,ViewGroup group){
            LinearLayout row=(LinearLayout)convert;
            if(row==null){row=ui.row();new Holder(row);}
            Holder h=(Holder)row.getTag();Entry e=getItem(pos);
            boolean on=chosen().contains(e.pkg);
            h.name.setText(e.name);h.pkg.setText(e.pkg);
            bindIcon(h,e);
            h.name.setTextColor(e.missing?ui.error:ui.text);
            h.box.setChecked(on);row.setBackgroundColor(on?ui.tint:ui.card);
            return row;
        }
    }
}
