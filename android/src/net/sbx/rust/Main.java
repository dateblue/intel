package net.sbx.rust;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.*;
import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;
public final class Main extends Activity {
    private TextView status;
    private File file(){return new File(getFilesDir(),"config.json");}
    private void update(){
        status.setText(Vpn.status+"\n"+(file().isFile()?"已保存测试配置":"请先导入 R2.1 Android 配置"));
    }
    private void button(LinearLayout l,String text,Runnable action){
        Button b=new Button(this);b.setText(text);b.setOnClickListener(v->action.run());l.addView(b);
    }
    @Override protected void onCreate(Bundle state){
        super.onCreate(state);
        LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);l.setPadding(54,135,54,70);
        TextView title=new TextView(this);title.setText("SB Rust  /  R2.1");title.setTextSize(28);l.addView(title);
        status=new TextView(this);status.setTextSize(16);status.setPadding(0,36,0,48);l.addView(status);
        button(l,"导入 JSON",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),1));
        button(l,"启动 VPN",()->{
            if(!file().isFile()){update();return;}
            Intent ask=VpnService.prepare(this);
            if(ask==null)start();else startActivityForResult(ask,2);
        });
        button(l,"停止 VPN",()->{stopService(new Intent(this,Vpn.class));update();});
        button(l,"打开 Yacd",()->{
            try{
                String address=new JSONObject(new String(Files.readAllBytes(file().toPath()),StandardCharsets.UTF_8))
                    .getJSONObject("experimental").getJSONObject("clash_api").getString("external_controller");
                if(!address.matches("127[.]0[.]0[.]1:[0-9]{1,5}"))throw new IOException();
                startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse("http://"+address+"/ui/")));
            }catch(Exception e){status.setText("请检查本机控制器配置与浏览器");}
        });
        setContentView(l);update();
    }
    final Runnable refresh=new Runnable(){public void run(){update();status.postDelayed(this,1500);}};
    @Override protected void onResume(){super.onResume();status.post(refresh);}
    @Override protected void onPause(){status.removeCallbacks(refresh);super.onPause();}
    private void start(){startForegroundService(new Intent(this,Vpn.class));}
    @Override protected void onActivityResult(int request,int result,Intent intent){
        super.onActivityResult(request,result,intent);
        if(result!=RESULT_OK)return;
        if(request==2){start();return;}
        if(request!=1||intent==null||intent.getData()==null)return;
        final Uri uri=intent.getData();
        new Thread(()->{
            try(InputStream in=getContentResolver().openInputStream(uri);ByteArrayOutputStream data=new ByteArrayOutputStream()){
                byte[] b=new byte[8192];int n;
                while((n=in.read(b))!=-1){if(n+data.size()>4194304)throw new IOException();data.write(b,0,n);}
                new JSONObject(data.toString("UTF-8")).getJSONArray("inbounds");
                File temp=File.createTempFile("import",".tmp",getFilesDir());
                Files.write(temp.toPath(),data.toByteArray());
                Files.move(temp.toPath(),file().toPath(),StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
                runOnUiThread(()->Toast.makeText(this,"已导入，重启 VPN 后生效",Toast.LENGTH_SHORT).show());
            }catch(Exception e){runOnUiThread(()->Toast.makeText(this,"导入失败，请使用 R2.1 JSON",Toast.LENGTH_LONG).show());}
        }).start();
    }
}
