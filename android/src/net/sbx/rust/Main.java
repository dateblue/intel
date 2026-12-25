package net.sbx.rust;

import android.app.Activity;
import android.content.*;
import android.net.Uri;
import android.net.VpnService;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.*;

public final class Main extends Activity {
    private static final int PICK=1, PERMISSION=2, FILTER=3, NOTIFY=4;
    private static final AtomicBoolean importing=new AtomicBoolean();
    private static volatile boolean profileChanged;
    private Ui ui;
    private HotspotPrefs hotspotPrefs;
    private TextView hotspot;
    private TextView state,detail,power,config,filter,panel,notice,dot;
    private int summaryGeneration;
    private long lastSize=-1,lastWrite=-1;
    private String controller;
    private boolean awaiting, exitAfterStop;
    private TextView exit;
    private Chronometer duration;
    private int last=-1;
    private LinearLayout linkBox;
    private TextView linkValue,policyValue,nodeValue,peerValue;
    private String renderedNetwork="";
    private boolean reconnect;
    private String displayVersion(){
        try{return getPackageManager().getPackageInfo(getPackageName(),0).versionName;}
        catch(android.content.pm.PackageManager.NameNotFoundException e){return "sb-rust";}
    }
    private boolean lastImport;
    private File file(){return new File(getFilesDir(),"config.json");}
    private void toast(String message){Toast.makeText(this,message,Toast.LENGTH_LONG).show();}
    private TextView row(LinearLayout box,int badge,String title,Runnable action){
        LinearLayout row=ui.row();ui.action(row,ui.card,18,action);
        ui.pad(row,16,16);
        ImageView symbol=new ImageView(this);
        symbol.setImageResource(badge);symbol.setColorFilter(ui.accent);
        symbol.setBackground(ui.shape(ui.tint,14));ui.pad(symbol,9,9);
        symbol.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        row.addView(symbol,ui.dp(42),ui.dp(42));ui.gap(row,14);
        LinearLayout label=ui.column();
        label.addView(ui.label(title,16,ui.text,true));
        TextView sub=ui.label("",13,ui.sub,false);ui.item(label,sub,3);
        row.addView(label,ui.stretch());ui.gap(row,8);
        row.addView(ui.label("›",24,ui.sub,false));
        ui.item(box,row,10);
        return sub;
    }
    private TextView statusRow(String label,int ink) {
        LinearLayout row=ui.row();
        TextView title=ui.label(label,13,0xffb7cede,false);
        row.addView(title);ui.gap(row,10);
        TextView value=ui.label("",14,ink,true);
        value.setGravity(Gravity.END|Gravity.CENTER_VERTICAL);
        value.setMaxLines(2);
        value.setEllipsize(android.text.TextUtils.TruncateAt.END);
        row.addView(value,ui.stretch());ui.item(linkBox,row,5);
        return value;
    }
    @Override protected void onCreate(Bundle b){
        super.onCreate(b);ui=new Ui(this);
        exitAfterStop=b!=null && b.getBoolean("exitAfterStop");
        reconnect=b!=null && b.getBoolean("reconnect");
        awaiting=b!=null && b.getBoolean("awaiting");
        LinearLayout root=ui.root();
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);
        root.addView(scroll,Ui.MATCH,Ui.MATCH);
        LinearLayout body=ui.column();scroll.addView(body,Ui.MATCH,Ui.WRAP);
        LinearLayout bar=ui.title(body,"sb-rust");
        TextView version=ui.label(displayVersion(),13,ui.accent,true);
        version.setBackground(ui.shape(ui.tint,16));ui.pad(version,12,5);bar.addView(version);
        LinearLayout content=ui.column();ui.pad(content,18,8);ui.item(body,content,0);
        LinearLayout hero=ui.column();ui.pad(hero,22,24);
        hero.setBackground(ui.hero());hero.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout tag=ui.row();tag.setGravity(Gravity.CENTER);
        dot=ui.label("●",12,Ui.GREEN,false);
        tag.addView(dot);ui.gap(tag,8);tag.addView(ui.label("设备 VPN",14,0xffc1d4e5,true));
        duration=new Chronometer(this);duration.setTextSize(14);
        duration.setTypeface(android.graphics.Typeface.MONOSPACE);
        duration.setTextColor(Ui.GREEN);duration.setGravity(Gravity.END);
        tag.addView(duration,ui.stretch());
        ui.item(hero,tag,0);
        state=ui.label("",29,Ui.WHITE,true);
        state.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        state.setGravity(Gravity.CENTER);ui.item(hero,state,10);
        detail=ui.label("",14,0xffbbcee2,false);
        detail.setGravity(Gravity.CENTER);ui.item(hero,detail,4);
        linkBox=ui.column();
        linkBox.setVisibility(View.GONE);
        linkBox.setBackground(ui.shape(0x161ee8c7,14));
        linkBox.setPadding(ui.dp(13),ui.dp(5),ui.dp(13),ui.dp(11));
        ui.item(hero,linkBox,11);
        linkValue=statusRow("底层网络",Ui.WHITE);
        policyValue=statusRow("DNS 策略",Ui.WHITE);
        nodeValue=statusRow("当前节点",Ui.WHITE);
        peerValue=statusRow("实际连接",Ui.GREEN);
        power=ui.button("",Ui.GREEN,Ui.NAVY,this::toggle);
        power.setTextSize(17);power.setCompoundDrawablePadding(ui.dp(8));power.setMinimumHeight(ui.dp(54));ui.item(hero,power,15);
        ui.item(content,hero,0);
        notice=ui.label("",14,ui.error,false);ui.item(content,notice,12);
        ui.item(content,ui.label("连接设置",15,ui.sub,true),16);
        config=row(content,R.drawable.ic_profile,"导入 JSON",this::pick);
        filter=row(content,R.drawable.ic_filter,"应用分流",()->startActivityForResult(new Intent(this,FilterActivity.class),FILTER));
        hotspotPrefs=new HotspotPrefs(this);
        hotspot=row(content,R.drawable.ic_hotspot,"热点共享",()->startActivity(new Intent(this,HotspotActivity.class)));
        panel=row(content,R.drawable.ic_dashboard,"打开 Yacd",this::openPanel);
        exit=ui.button("退出应用",ui.bg,ui.sub,this::closeApp);
        ui.item(content,exit,12);
        TextView foot=ui.label("配置与应用名单仅保存在本机",12,ui.sub,false);
        foot.setGravity(Gravity.CENTER);ui.item(content,foot,4);ui.gap(content,20);
        readSummary();render();
    }
    private void readSummary(){
        File f=file();
        if(!f.isFile()){
            ++summaryGeneration;lastSize=-1;lastWrite=-1;
            controller=null;config.setText("选择 Android 配置文件");updatePanel();
        }else if(f.length()!=lastSize || f.lastModified()!=lastWrite){
            lastSize=f.length();lastWrite=f.lastModified();
            final int generation=++summaryGeneration;
            controller=null;config.setText("正在读取配置…");updatePanel();
            // Even a 4 MiB rules profile must not block drawing the activity.
            new Thread(()->{
                int size=-1;
                String address=null;
                try{
                    if(f.length()>4194304)throw new IOException();
                    JSONObject root=new JSONObject(new String(Files.readAllBytes(f.toPath()),StandardCharsets.UTF_8));
                    JSONObject route=root.optJSONObject("route");
                    JSONArray sets=route==null?null:route.optJSONArray("rule_set");
                    size=sets==null?0:sets.length();
                    address=Vpn.controller(root);
                }catch(Exception ignored){}
                final String api=address;
                final int number=size;
                runOnUiThread(()->{
                    if(isDestroyed()||isFinishing()||summaryGeneration!=generation)return;
                    controller=api;
                    config.setText(number<0?"请检查已保存的配置":"已导入  ·  "+number+" 个规则集");
                    updatePanel();
                });
            },"profile-summary").start();
        }
        updatePanel();
        try{filter.setText(AppPrefs.summary(new AppPrefs(this).policy()));}
        catch(IllegalArgumentException e){filter.setText("请重新保存应用名单");}
        last=-1;
    }
    private String panelAddress(){
        return Vpn.state()==Vpn.ACTIVE?Vpn.activeController:controller;
    }
    private void updatePanel(){
        String api=panelAddress();
        panel.setText(api==null?"需要本机控制器":api+"  ·  代理与连接");
    }
    private void render(){
        int phase=Vpn.state();boolean loading=importing.get();
        if(exitAfterStop && !Vpn.busy()){
            exitAfterStop=false;
            finishAndRemoveTask();
            return;
        }
        if(reconnect && !Vpn.busy()){
            reconnect=false;profileChanged=false;
            if(phase!=Vpn.FAILED){toggle();return;}
        }
        String network="",link="",node="",group="",connection="";
        if(phase==Vpn.ACTIVE) {
            LinkFamily.View view=Vpn.network;
            int seen=0,live=0,recent=0;
            String snapshot=Vpn.panelStatus();
            if(snapshot!=null)try {
                JSONObject panel=new JSONObject(snapshot);
                group=panel.optString("group","");
                if(!panel.isNull("node"))node=panel.optString("node","");
                seen=panel.optInt("seen",0);
                live=panel.optInt("active",0);
                recent=panel.optInt("last",0);
            } catch(JSONException ignored){}
            link=view.describe(seen);
            connection=LinkFamily.connection(node,live,recent);
            network=link+"\n"+snapshot+"\n"+Vpn.applied+"\n"+Vpn.dnsPolicy;
        }
        String sharing=hotspotPrefs.summary();
        if(!android.text.TextUtils.equals(hotspot.getText(),sharing))hotspot.setText(sharing);
        if(last==phase && lastImport==loading && network.equals(renderedNetwork))return;
        renderedNetwork=network;
        if(lastImport && !loading)readSummary();
        last=phase;lastImport=loading;
        boolean busy=Vpn.busy();
        if(!busy)profileChanged=false;
        String title,desc;
        switch(phase){
        case Vpn.STARTING:title="正在连接";desc="正在加载配置、规则集和虚拟网卡";break;
        case Vpn.STOPPING:title="正在断开";desc="正在释放连接和虚拟网卡";break;
        case Vpn.ACTIVE:title="VPN 已连接";desc=Vpn.applied
                +(group.isEmpty() || group.equals(node)?"":"  ·  "+group);break;
        case Vpn.FAILED:title="连接未建立";desc="检查下方提示后重试";break;
        default:title="未连接";desc=file().isFile()?"配置已就绪，点按启动 VPN":"首次使用请先导入 Android JSON";
        }
        dot.setTextColor(phase==Vpn.ACTIVE?Ui.GREEN:phase==Vpn.FAILED?0xffff9e90:busy?0xffffcf73:0xff91a6be);
        updatePanel();
        boolean active=phase==Vpn.ACTIVE;
        linkBox.setVisibility(active?View.VISIBLE:View.GONE);
        if(active) {
            linkValue.setText(link);
            policyValue.setText(Vpn.dnsPolicy);
            nodeValue.setText(node.isEmpty()?"等待选定":node);
            peerValue.setText(connection);
        }
        duration.setVisibility(active?View.VISIBLE:View.GONE);
        if(active){duration.setBase(Vpn.connectedSince);duration.start();}else duration.stop();
        state.setText(title);detail.setText(desc);
        power.setText(phase==Vpn.STOPPING?"正在断开…":busy?phase==Vpn.STARTING?"取消连接":"断开 VPN":
            loading?"正在校验配置…":awaiting?"等待系统授权…":file().isFile()?"启动 VPN":"选择配置");
        power.setEnabled(phase!=Vpn.STOPPING && (busy || (!awaiting && !loading)));
        power.setAlpha(power.isEnabled()?1f:.65f);
        exit.setText(exitAfterStop?"正在退出…":busy?"断开并退出":"退出应用");
        exit.setEnabled(!awaiting && !exitAfterStop);
        exit.setTextColor(busy?ui.error:ui.sub);
        String tip=phase==Vpn.FAILED?Vpn.message():profileChanged?"新设置将在下次启动 VPN 时生效":"";
        notice.setText(tip);notice.setVisibility(tip.isEmpty()?View.GONE:View.VISIBLE);
    }
    private final Runnable refresh=new Runnable(){
        public void run(){
            render();
            if(!isFinishing() && !isDestroyed())
                state.postDelayed(this,(last==Vpn.STARTING||last==Vpn.STOPPING)?175:1000);
        }
    };
    @Override protected void onResume(){super.onResume();readSummary();redraw();}
    @Override protected void onPause(){state.removeCallbacks(refresh);duration.stop();super.onPause();}
    @Override protected void onSaveInstanceState(Bundle out){
        out.putBoolean("reconnect",reconnect);
        out.putBoolean("exitAfterStop",exitAfterStop);
        out.putBoolean("awaiting",awaiting);
        super.onSaveInstanceState(out);
    }
    private void redraw(){
        last=-1;state.removeCallbacks(refresh);state.post(refresh);
    }
    private void closeApp(){
        reconnect=false;
        if(!Vpn.busy()){finishAndRemoveTask();return;}
        exitAfterStop=true;
        Vpn.disconnect();
        redraw();
    }
    private void pick(){
        if(importing.get()||exitAfterStop||awaiting)return;
        try{startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),PICK);}
        catch(ActivityNotFoundException e){toast("未找到文件选择器");}
    }
    private void openPanel(){
        if(exitAfterStop)return;
        String address=panelAddress();
        if(address==null){toast("请在 JSON 中设置本机 Yacd 地址");return;}
        if(Vpn.state()!=Vpn.ACTIVE){toast("请先启动 VPN 并等待内核就绪");return;}
        try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse("http://"+address+"/ui/#/proxies")));}
        catch(ActivityNotFoundException e){toast("没有可用浏览器");}
    }
    private void toggle(){
        if(Vpn.busy()){Vpn.disconnect();redraw();return;}
        if(awaiting||importing.get()||exitAfterStop)return;
        if(!file().isFile()){pick();return;}
        awaiting=true;last=-1;render();
        if(Build.VERSION.SDK_INT>=33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=android.content.pm.PackageManager.PERMISSION_GRANTED
                && !getPreferences(0).getBoolean("notified",false)){
            getPreferences(0).edit().putBoolean("notified",true).apply();
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},NOTIFY);
        }else prepare();
    }
    @Override public void onRequestPermissionsResult(int code,String[] names,int[] grants){
        super.onRequestPermissionsResult(code,names,grants);
        if(code==NOTIFY)prepare();
    }
    private void prepare(){
        try{
            Intent ask=VpnService.prepare(this);
            if(ask==null)startVpn();else startActivityForResult(ask,PERMISSION);
        }catch(RuntimeException e){awaiting=false;last=-1;toast("无法申请系统 VPN 权限");}
    }
    private void startVpn(){
        try{Vpn.connect(this);}
        catch(RuntimeException e){toast("无法启动 VPN 服务");}
        finally{awaiting=false;redraw();}
    }
    @Override protected void onActivityResult(int request,int result,Intent intent){
        super.onActivityResult(request,result,intent);
        if(exitAfterStop)return;
        if(request==PERMISSION){
            awaiting=false;last=-1;
            if(result==RESULT_OK)startVpn();else toast("未授予 VPN 权限");return;
        }
        if(result!=RESULT_OK)return;
        if(request==FILTER){
            profileChanged=Vpn.busy();readSummary();redraw();
            if(Vpn.state()==Vpn.ACTIVE)new android.app.AlertDialog.Builder(this)
                .setTitle("应用分流已保存")
                .setMessage("重新连接 VPN 后新名单才会生效。当前连接将短暂中断。")
                .setNegativeButton("稍后",null)
                .setPositiveButton("立即重连",(dialog,which)->{
                    if(Vpn.state()==Vpn.ACTIVE && !exitAfterStop){
                        reconnect=true;Vpn.disconnect();redraw();
                    }
                }).show();
            return;
        }
        if(request!=PICK || intent==null||intent.getData()==null||!importing.compareAndSet(false,true))return;
        final Uri uri=intent.getData();last=-1;render();
        new Thread(()->importProfile(uri),"profile-check").start();
    }
    private void importProfile(Uri uri){
        File tmp=null;
        String msg;
        try(InputStream in=getContentResolver().openInputStream(uri);ByteArrayOutputStream data=new ByteArrayOutputStream()){
            if(in==null)throw new IOException();
            byte[] b=new byte[8192];int n;
            while((n=in.read(b))!=-1){
                if(n+data.size()>4194304)throw new Vpn.ProfileError("配置文件不能超过 4 MiB");
                data.write(b,0,n);
            }
            byte[] raw=data.toByteArray();
            Vpn.validate(raw,getFilesDir());
            tmp=File.createTempFile("import",".tmp",getFilesDir());
            Files.write(tmp.toPath(),raw);
            Files.move(tmp.toPath(),file().toPath(),StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
            profileChanged=Vpn.busy();msg=profileChanged?"配置已保存，重启 VPN 生效":"配置通过校验，已保存";
        }catch(Vpn.ProfileError e){msg=e.getMessage();}
        catch(Exception e){msg="导入失败，请检查 JSON 和文件读取权限";}
        finally{if(tmp!=null)tmp.delete();importing.set(false);}
        final String result=msg;
        runOnUiThread(()->{
            if(!isDestroyed()&&!isFinishing()){lastWrite=-1;readSummary();render();}
            Toast.makeText(getApplicationContext(),result,Toast.LENGTH_LONG).show();
        });
    }
}
