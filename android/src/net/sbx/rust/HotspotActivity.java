package net.sbx.rust;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.widget.*;
import android.content.ClipData;
import android.content.ClipboardManager;

public final class HotspotActivity extends Activity {
    private Ui ui;
    private HotspotPrefs prefs;
    private Switch lan,hotspot;
    private EditText port,pinned,clients;
    private TextView live,copy,tip,diagnostics,usage;
    private LinearLayout usageCard;
    private void showUsage(boolean reset){
        String text=Vpn.hotspotStats(reset);
        if(text==null){
            if(reset)Toast.makeText(this,"共享状态正在更新，请稍后重试",Toast.LENGTH_SHORT).show();
            return;
        }
        if(!text.contentEquals(usage.getText()))usage.setText(text);
        if(reset)Toast.makeText(this,"已清零，现有连接继续运行",Toast.LENGTH_SHORT).show();
    }
    private final Runnable refresh=new Runnable(){
        public void run(){
            String now=prefs.summary();
            if(!now.contentEquals(live.getText()))live.setText(now);
            String details=Vpn.state()==Vpn.ACTIVE?Vpn.shareDiagnostics:"";
            if(!details.contentEquals(diagnostics.getText()))diagnostics.setText(details);
            diagnostics.setVisibility(details.isEmpty()?android.view.View.GONE:android.view.View.VISIBLE);
            boolean ready=now.contains("  ·  已监听  ·  ");
            copy.setVisibility(ready?android.view.View.VISIBLE:android.view.View.GONE);
            usageCard.setVisibility(ready?android.view.View.VISIBLE:android.view.View.GONE);
            if(ready)showUsage(false);
            else if(usage.length()>0)usage.setText("");
            if(!isDestroyed() && !isFinishing())live.postDelayed(this,1000);
        }
    };
    private Switch toggle(LinearLayout box,String label,boolean checked){
        Switch s=new Switch(this);
        s.setText(label);s.setTextColor(ui.text);s.setTextSize(16);
        s.setGravity(Gravity.CENTER_VERTICAL);s.setMinHeight(ui.dp(50));
        s.setSwitchPadding(ui.dp(10));s.setChecked(checked);ui.item(box,s,0);
        return s;
    }
    private EditText field(LinearLayout box,String label,String placeholder,String value,int type){
        TextView name=ui.label(label,14,ui.text,true);
        ui.item(box,name,16);
        EditText edit=new EditText(this);
        edit.setId(android.view.View.generateViewId());name.setLabelFor(edit.getId());
        edit.setSaveEnabled(false);
        edit.setInputType(type);edit.setSingleLine();edit.setTextSize(16);
        edit.setTextColor(ui.text);edit.setHintTextColor(ui.sub);edit.setHint(placeholder);
        edit.setBackground(ui.shape(ui.bg,12));ui.pad(edit,12,13);
        edit.setText(value);ui.item(box,edit,7);return edit;
    }
    @Override protected void onCreate(Bundle state){
        super.onCreate(state);
        ui=new Ui(this);prefs=new HotspotPrefs(this);
        HotspotPolicy current=prefs.read();
        LinearLayout root=ui.root();
        ScrollView scroller=new ScrollView(this);root.addView(scroller,Ui.MATCH,Ui.MATCH);
        LinearLayout body=ui.column();scroller.addView(body,Ui.MATCH,Ui.WRAP);
        LinearLayout bar=ui.title(body,"热点共享");
        bar.addView(ui.button("返回",ui.tint,ui.accent,this::finish));
        LinearLayout content=ui.column();ui.pad(content,18,8);ui.item(body,content,0);
        LinearLayout hero=ui.column();hero.setBackground(ui.hero());ui.pad(hero,18,17);
        ui.item(hero,ui.label("显式代理   /   HTTP + SOCKS5",13,Ui.GREEN,true),0);
        live=ui.label("",18,Ui.WHITE,true);live.setTextIsSelectable(true);ui.item(hero,live,8);
        copy=ui.button("复制代理地址",Ui.GREEN,Ui.NAVY,()->{
            String address=prefs.summary().split("  ·  ",2)[0];
            if(!address.matches("[0-9.]+:[0-9]+"))return;
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("sb-rust",address));
            Toast.makeText(this,"已复制 "+address,Toast.LENGTH_SHORT).show();
        });
        ui.item(hero,copy,13);ui.item(content,hero,0);
        diagnostics=ui.label("",13,ui.sub,false);
        diagnostics.setTextIsSelectable(true);ui.item(content,diagnostics,8);
        usageCard=ui.column();
        usageCard.setBackground(ui.shape(ui.card,20));ui.pad(usageCard,16,14);
        usageCard.setVisibility(android.view.View.GONE);
        usage=ui.label("",14,ui.text,false);usage.setTextIsSelectable(true);
        ui.item(usageCard,usage,0);
        ui.item(usageCard,ui.label("仅统计经过本机代理的连接。可先清零，再打开电视应用，观察对应 IP 的请求和流量。",13,ui.sub,false),10);
        ui.item(usageCard,ui.button("清零统计",ui.tint,ui.accent,()->showUsage(true)),10);
        ui.item(content,usageCard,12);
        LinearLayout box=ui.column();box.setBackground(ui.shape(ui.card,20));ui.pad(box,16,12);
        ui.item(content,box,14);
        lan=toggle(box,"允许局域网连接",state==null?current.lan:state.getBoolean("lan"));
        hotspot=toggle(box,"热点代理共享",state==null?current.sharing:state.getBoolean("hotspot"));
        hotspot.setEnabled(lan.isChecked());
        lan.setOnCheckedChangeListener((v,on)->{
            hotspot.setEnabled(on);if(!on)hotspot.setChecked(false);
        });
        ui.item(box,ui.label("请先开启个人热点和手机 VPN。开启两个开关后，点下方「保存并应用」。",13,ui.sub,false),3);
        int text=InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        port=field(box,"混合代理端口","1024 至 65535",
            state==null?Integer.toString(current.port):state.getString("port"),InputType.TYPE_CLASS_NUMBER);
        pinned=field(box,"手机热点 IPv4（可选）","自动识别失败时填热点网关",
            state==null?current.pinned:state.getString("pinned"),text);
        clients=field(box,"允许的设备 IPv4（可选）","多个地址用逗号分隔",
            state==null?current.clientList():state.getString("clients"),text);
        ui.item(box,ui.label("自动识别失败时，请同时填写热点网关和允许的设备地址。正常识别时，名单留空允许热点子网内的设备。仅在私人加密热点上使用。",13,ui.sub,false),9);
        tip=ui.label("",14,ui.error,false);tip.setVisibility(android.view.View.GONE);ui.item(content,tip,8);
        ui.item(content,ui.button("保存并应用",ui.accent,ui.dark?Ui.NAVY:Ui.WHITE,this::save),14);
        ui.item(content,ui.button("立即停止共享",ui.card,ui.error,()->{
            HotspotPolicy p=prefs.read();
            prefs.save(new HotspotPolicy(false,false,p.port,p.pinned,p.clientList()));
            lan.setChecked(false);hotspot.setChecked(false);tip.setVisibility(android.view.View.GONE);
            live.setText(prefs.summary());copy.setVisibility(android.view.View.GONE);
            diagnostics.setVisibility(android.view.View.GONE);
            usageCard.setVisibility(android.view.View.GONE);usage.setText("");
        }),10);
        ui.item(content,ui.label("在电视上选择手动 HTTP 代理，分别填写上方显示的地址和端口。仅支持使用代理的应用，连接热点本身不会自动代理所有流量。",13,ui.sub,false),12);
        ui.gap(content,22);
    }
    private void save(){
        try{
            int value;
            try{value=Integer.parseInt(port.getText().toString().trim());}
            catch(NumberFormatException e){throw new IllegalArgumentException("请填写有效端口");}
            HotspotPolicy p=new HotspotPolicy(lan.isChecked(),hotspot.isChecked(),value,
                pinned.getText().toString(),clients.getText().toString());
            prefs.save(p);
            tip.setVisibility(android.view.View.GONE);
            Toast.makeText(this,"设置已保存",Toast.LENGTH_SHORT).show();
            live.setText(prefs.summary());
            live.post(()->live.requestRectangleOnScreen(new android.graphics.Rect(0,0,live.getWidth(),live.getHeight())));
        }catch(IllegalArgumentException e){
            tip.setText(e.getMessage());tip.setVisibility(android.view.View.VISIBLE);
        }
    }
    @Override protected void onResume(){super.onResume();refresh.run();}
    @Override protected void onPause(){live.removeCallbacks(refresh);super.onPause();}
    @Override protected void onSaveInstanceState(Bundle state){
        state.putBoolean("lan",lan.isChecked());state.putBoolean("hotspot",hotspot.isChecked());
        state.putString("port",port.getText().toString());state.putString("pinned",pinned.getText().toString());
        state.putString("clients",clients.getText().toString());super.onSaveInstanceState(state);
    }
}
