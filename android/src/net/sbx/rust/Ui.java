package net.sbx.rust;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.*;
import android.graphics.drawable.*;
import android.os.Build;
import android.view.*;
import android.widget.*;

final class Ui {
    static final int MATCH=-1, WRAP=-2;
    final Activity a;
    final boolean dark;
    final int bg, card, text, sub, line, accent, tint, error;
    static final int NAVY=0xff0a1d33, GREEN=0xff50f1ce, WHITE=0xffffffff;
    Ui(Activity a) {
        this.a=a;
        dark=(a.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)==Configuration.UI_MODE_NIGHT_YES;
        bg=dark?0xff0b1320:0xfff3f6fa;
        card=dark?0xff152334:WHITE;
        text=dark?0xfff1f6fa:0xff10223b;
        sub=dark?0xffa2b4cb:0xff586b83;
        line=dark?0xff2c3e52:0xffe1e8f1;
        accent=dark?GREEN:0xff006e60;
        tint=dark?0xff153d3f:0xffdff6ef;
        error=dark?0xffffa596:0xffaa3726;
        Window w=a.getWindow();
        w.setStatusBarColor(bg);
        w.setNavigationBarColor(bg);
        if(!dark) w.getDecorView().setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
    }
    int dp(int d){ return Math.round(a.getResources().getDisplayMetrics().density*d); }
    LinearLayout column() {
        LinearLayout c=new LinearLayout(a);c.setOrientation(LinearLayout.VERTICAL);return c;
    }
    LinearLayout row() {
        LinearLayout c=new LinearLayout(a);c.setGravity(Gravity.CENTER_VERTICAL);return c;
    }
    LinearLayout root() {
        LinearLayout root=column();
        root.setBackgroundColor(bg);
        if(Build.VERSION.SDK_INT>=30){
            a.getWindow().setDecorFitsSystemWindows(false);
            root.setOnApplyWindowInsetsListener((v,i)->{
                Insets b=i.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout()|WindowInsets.Type.ime());
                v.setPadding(b.left,b.top,b.right,b.bottom);
                return i;
            });
        }
        a.setContentView(root);
        return root;
    }
    TextView label(String s,int sp,int color,boolean bold) {
        TextView t=new TextView(a);
        t.setText(s);t.setTextSize(sp);t.setTextColor(color);
        if(bold)t.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        return t;
    }
    GradientDrawable hero(){
        GradientDrawable d=new GradientDrawable(GradientDrawable.Orientation.TL_BR,
            new int[]{0xff0b223e,0xff112f4c,0xff0b444e});
        d.setCornerRadius(dp(26));
        return d;
    }
    GradientDrawable shape(int color,int radius) {
        GradientDrawable d=new GradientDrawable();
        d.setColor(color);d.setCornerRadius(dp(radius));return d;
    }
    void action(View t,int color,int radius,Runnable r) {
        t.setBackground(new RippleDrawable(ColorStateList.valueOf(0x305ca8bf),shape(color,radius),null));
        t.setOnClickListener(v->r.run());t.setFocusable(true);
        t.setMinimumHeight(dp(48));
        t.setAccessibilityDelegate(new View.AccessibilityDelegate(){
            @Override public void onInitializeAccessibilityNodeInfo(View v, android.view.accessibility.AccessibilityNodeInfo n) {
                super.onInitializeAccessibilityNodeInfo(v,n);
                n.setClassName(Button.class.getName());
            }
        });
    }
    TextView button(String s,int color,int ink,Runnable click) {
        TextView v=label(s,15,ink,true);v.setGravity(Gravity.CENTER);
        action(v,color,15,click);v.setPadding(dp(12),dp(9),dp(12),dp(9));return v;
    }
    LinearLayout.LayoutParams stretch(){ return new LinearLayout.LayoutParams(0,WRAP,1); }
    void item(LinearLayout box,View child,int top){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(MATCH,WRAP);
        p.topMargin=dp(top);box.addView(child,p);
    }
    void pad(View v,int x,int y){v.setPadding(dp(x),dp(y),dp(x),dp(y));}
    void gap(LinearLayout parent,int d){parent.addView(new Space(a),dp(d),dp(d));}
    LinearLayout title(LinearLayout p,String s) {
        LinearLayout bar=row();pad(bar,20,14);p.addView(bar,MATCH,WRAP);
        ImageView mark=new ImageView(a);mark.setImageResource(R.drawable.ic_mark);
        mark.setBackground(shape(NAVY,13));bar.addView(mark,dp(42),dp(42));gap(bar,12);
        bar.addView(label(s,22,text,true),stretch());
        return bar;
    }
}
