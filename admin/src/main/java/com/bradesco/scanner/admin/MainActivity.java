package com.bradesco.scanner.admin;

import android.app.*;
import android.content.*;
import android.net.Uri;
import android.os.*;
import android.webkit.*;
import android.widget.Toast;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Offline reader: imports only files explicitly selected by the owner. */
public class MainActivity extends Activity {
  private static final int PICK=18,MAX_BYTES=2_500_000;
  private WebView web; private volatile boolean unlocked=false;
  private int failures=0; private long blockedUntil=0; private boolean choosing=false;
  @Override public void onCreate(Bundle b) {
    super.onCreate(b);
    getWindow().setStatusBarColor(0xff0d060a);getWindow().setNavigationBarColor(0xff0d060a);
    web=new WebView(this);web.setBackgroundColor(0xff080608);
    web.getSettings().setJavaScriptEnabled(true);
    web.getSettings().setAllowFileAccessFromFileURLs(false);
    web.getSettings().setAllowUniversalAccessFromFileURLs(false);
    web.addJavascriptInterface(new Bridge(),"Native");
    web.setWebViewClient(new WebViewClient(){
      @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r) {
        return !("file".equalsIgnoreCase(r.getUrl().getScheme()) &&
          "android_asset".equals(r.getUrl().getHost()));
      }
    });
    setContentView(web);web.loadUrl("file:///android_asset/admin.html");
  }
  private void ui(String js){runOnUiThread(()->web.evaluateJavascript(js,null));}
  public class Bridge {
    @JavascriptInterface public synchronized boolean unlock(String pin) {
      if(System.currentTimeMillis()<blockedUntil)return false;
      if("5653".equals(pin)){unlocked=true;failures=0;return true;}
      failures++;unlocked=false;
      if(failures>=5){blockedUntil=System.currentTimeMillis()+30000;failures=0;}
      return false;
    }
    @JavascriptInterface public void lock(){unlocked=false;}
    @JavascriptInterface public void importReport() {
      if(!unlocked)return;
      runOnUiThread(()->{
        choosing=true;
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/json");
        startActivityForResult(i,PICK);
      });
    }
    @JavascriptInterface public String list() {
      if(!unlocked)return "[]";
      JSONArray a=new JSONArray();
      File[] files=getFilesDir().listFiles((d,n)->n.startsWith("audit_")&&n.endsWith(".json"));
      if(files==null)return "[]";
      Arrays.sort(files,(x,y)->Long.compare(y.lastModified(),x.lastModified()));
      for(File f:files) {
        try {
          JSONObject r=new JSONObject(read(new FileInputStream(f)));
          JSONObject e=new JSONObject();
          e.put("id",f.getName());
          e.put("date",r.optLong("createdAtEpochMs"));
          JSONObject dev=r.optJSONObject("device");
          e.put("device",dev==null?"Android":dev.optString("model","Android"));
          JSONObject sum=r.optJSONObject("summary");
          e.put("events",sum==null?0:sum.optInt("targetUsageEvents"));
          a.put(e);
        }catch(Exception ignored){}
      }
      return a.toString();
    }
    @JavascriptInterface public String open(String filename) {
      if(!unlocked || !filename.matches("audit_[0-9]{13}_[0-9]{3}\\.json"))return "{}";
      try{return read(new FileInputStream(new File(getFilesDir(),filename)));}
      catch(Exception ex){return "{}";}
    }
  }
  @Override protected void onActivityResult(int request,int result,Intent data) {
    super.onActivityResult(request,result,data);choosing=false;
    if(request!=PICK || !unlocked || result!=RESULT_OK || data==null || data.getData()==null)return;
    try {
      String content=read(getContentResolver().openInputStream(data.getData()));
      JSONObject r=new JSONObject(content);
      if(!"bradesco.scanner.audit.v1".equals(r.optString("schema")) ||
          r.optJSONObject("summary")==null || r.optJSONArray("usageEvents")==null)
        throw new Exception("Formato de auditoria invalido");
      String file=String.format(Locale.US,"audit_%013d_%03d.json",System.currentTimeMillis(),new Random().nextInt(1000));
      try(OutputStream out=new FileOutputStream(new File(getFilesDir(),file))) {
        out.write(r.toString().getBytes(StandardCharsets.UTF_8));
      }
      Toast.makeText(this,"Relatorio importado",Toast.LENGTH_SHORT).show();
      ui("window.reload&&window.reload()");
    }catch(Exception e){
      Toast.makeText(this,"Erro ao importar arquivo: "+e.getMessage(),Toast.LENGTH_LONG).show();
    }
  }
  @Override protected void onPause(){
    super.onPause();
    if(!choosing){unlocked=false;ui("window.lockPanel&&window.lockPanel()");}
  }
  private static String read(InputStream in)throws Exception {
    if(in==null)throw new IOException("No stream");
    try(InputStream source=in;ByteArrayOutputStream out=new ByteArrayOutputStream()){
      byte[] b=new byte[4096];int n;
      while((n=source.read(b))!=-1) {
        if(out.size()+n>MAX_BYTES)throw new IOException("Arquivo maior que limite");
        out.write(b,0,n);
      }
      return out.toString("UTF-8");
    }
  }
}