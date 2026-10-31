package com.bradesco.scanner.scanner;

import android.app.*;
import android.app.AppOpsManager;
import android.app.usage.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.*;
import android.provider.DocumentsContract;
import android.provider.Settings;
import android.webkit.*;
import android.widget.Toast;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Voluntary, local-only audit. No network permissions or background recording. */
public class MainActivity extends Activity {
  private static final int FOLDER = 51, EXPORT = 52, MAX_NODES = 1200;
  private static final long DAY = 86400000L;
  private static final String[][] APPS = {
    {"Discord","com.discord"}, {"Roblox","com.roblox.client"},
    {"ZArchiver","ru.zdevs.zarchiver"}, {"App Usage","com.a0soft.gphone.uninstaller"}
  };
  private WebView web;
  private boolean running = false;
  private String latest = "", toExport = "";
  private String treeUri = "";

  @Override public void onCreate(Bundle b) {
    super.onCreate(b);
    getWindow().setStatusBarColor(0xff0d060a);
    getWindow().setNavigationBarColor(0xff0d060a);
    treeUri = getPreferences(0).getString("folder", "");
    try { latest = read(new File(getFilesDir(), "last.json")); } catch(Exception ignored){}
    web = new WebView(this);
    web.setBackgroundColor(0xff080608);
    web.getSettings().setJavaScriptEnabled(true);
    web.getSettings().setAllowFileAccessFromFileURLs(false);
    web.getSettings().setAllowUniversalAccessFromFileURLs(false);
    web.addJavascriptInterface(new Bridge(), "Native");
    web.setWebViewClient(new WebViewClient() {
      @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
        return !("file".equalsIgnoreCase(req.getUrl().getScheme()) &&
            "android_asset".equals(req.getUrl().getHost()));
      }
    });
    setContentView(web);
    web.loadUrl("file:///android_asset/scanner.html");
  }
  private void ui(String js) { runOnUiThread(() -> web.evaluateJavascript(js, null)); }
  private boolean permission() {
    AppOpsManager a = (AppOpsManager)getSystemService(APP_OPS_SERVICE);
    return a != null && a.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
      android.os.Process.myUid(),getPackageName()) == AppOpsManager.MODE_ALLOWED;
  }
  public class Bridge {
    @JavascriptInterface public String status() {
      try {return new JSONObject().put("usage",permission()).put("folder",!treeUri.isEmpty())
        .put("busy",running).put("hasReport",!latest.isEmpty()).toString();}
      catch(Exception e){return "{}";}
    }
    @JavascriptInterface public String report() { return latest; }
    @JavascriptInterface public void grantUsage() { runOnUiThread(() ->
      new AlertDialog.Builder(MainActivity.this).setTitle("Permissao de historico de uso")
        .setMessage("O Android pode compartilhar eventos visiveis das ultimas 24 horas. A concessao e opcional e revogavel nas configuracoes.")
        .setNegativeButton("Cancelar",null)
        .setPositiveButton("Abrir configuracoes",(d,w)->startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))).show()); }
    @JavascriptInterface public void chooseFolder() { runOnUiThread(() ->
      new AlertDialog.Builder(MainActivity.this).setTitle("Selecionar uma pasta")
        .setMessage("Apenas nomes, tamanhos e datas de arquivos relevantes serao inventariados. Voce escolhe a pasta e pode retirar a permissao.")
        .setNegativeButton("Cancelar",null)
        .setPositiveButton("Escolher",(d,w)->{
          Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
          i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
          startActivityForResult(i,FOLDER);
        }).show()); }
    @JavascriptInterface public void scan() { runOnUiThread(() -> {
      if(running)return;
      new AlertDialog.Builder(MainActivity.this)
        .setTitle("Confirmar auditoria autorizada")
        .setMessage("Consulta local de eventos de uso dos ultimos 24h, presenca de quatro apps e metadados da pasta selecionada. O relatorio so sai do aparelho quando voce escolher exportar. Sem coleta de mensagens, dados privados ou logs de outros apps.")
        .setNegativeButton("Cancelar",null)
        .setPositiveButton("Concordo e iniciar",(d,w)->startScan()).show();
    }); }
    @JavascriptInterface public void export() { runOnUiThread(() -> {
      if(latest.isEmpty()) {Toast.makeText(MainActivity.this,"Execute uma auditoria primeiro",Toast.LENGTH_SHORT).show();return;}
      toExport=latest;
      Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);
      i.addCategory(Intent.CATEGORY_OPENABLE); i.setType("application/json");
      i.putExtra(Intent.EXTRA_TITLE,"BradescoScanner_"+System.currentTimeMillis()+".json");
      startActivityForResult(i,EXPORT);
    }); }
  }
  @Override protected void onActivityResult(int req,int res,Intent data) {
    super.onActivityResult(req,res,data);
    if(res!=RESULT_OK || data==null || data.getData()==null)return;
    Uri u=data.getData();
    try {
      if(req==FOLDER) {
        getContentResolver().takePersistableUriPermission(u,Intent.FLAG_GRANT_READ_URI_PERMISSION);
        treeUri=u.toString();
        getPreferences(0).edit().putString("folder",treeUri).apply();
        ui("window.updateState&&window.updateState()");
      } else if(req==EXPORT) {
        try(OutputStream out=getContentResolver().openOutputStream(u)) {
          if(out==null)throw new IOException("invalid output");
          out.write(toExport.getBytes(StandardCharsets.UTF_8));
        }
        toExport="";
        Toast.makeText(this,"JSON exportado por sua escolha",Toast.LENGTH_LONG).show();
      }
    }catch(Exception e){Toast.makeText(this,"Operacao sem permissao: "+e.getClass().getSimpleName(),Toast.LENGTH_LONG).show();}
  }
  private void startScan() {
    if(running)return;
    running=true;ui("window.busy&&window.busy(true)");
    new Thread(() -> {
      try {
        String result=collect().toString(2);
        try(OutputStream o=new FileOutputStream(new File(getFilesDir(),"last.json"))) {
          o.write(result.getBytes(StandardCharsets.UTF_8));
        }
        latest=result;
        ui("window.showReport&&window.showReport("+JSONObject.quote(result)+")");
      }catch(Exception e) {
        ui("window.error&&window.error("+JSONObject.quote(e.getClass().getSimpleName())+")");
      }finally {running=false;ui("window.busy&&window.busy(false)");}
    },"voluntary-audit").start();
  }
  private JSONObject collect() throws Exception {
    long now=System.currentTimeMillis(),since=now-DAY;
    JSONObject data=new JSONObject();
    data.put("schema","bradesco.scanner.audit.v1");
    data.put("createdAtEpochMs",now).put("fromEpochMs",since).put("windowHours",24);
    data.put("device",new JSONObject().put("manufacturer",Build.MANUFACTURER)
      .put("model",Build.MODEL).put("android",Build.VERSION.RELEASE));
    data.put("privacy",new JSONObject().put("consentConfirmed",true).put("autoUpload",false));
    JSONArray packages=new JSONArray(), events=new JSONArray(), files=new JSONArray(),changes=new JSONArray();
    Set<String> tracked=new HashSet<>();
    for(String[] pair:APPS) {
      tracked.add(pair[1]);boolean installed;
      try {getPackageManager().getPackageInfo(pair[1],0);installed=true;}
      catch(Exception e){installed=false;}
      packages.put(new JSONObject().put("name",pair[0]).put("package",pair[1])
        .put("installedInVisibleProfile",installed));
    }
    data.put("apps",packages);
    JSONObject diag=new JSONObject(); int total=0; boolean truncated=false;
    if(!permission())diag.put("state","PERMISSAO_NAO_CONCEDIDA");
    else {
      try {
        UsageStatsManager mgr=(UsageStatsManager)getSystemService(USAGE_STATS_SERVICE);
        UsageEvents ue=mgr==null?null:mgr.queryEvents(since,now);
        if(ue==null)diag.put("state","NAO_DISPONIVEL");
        else {
          UsageEvents.Event e=new UsageEvents.Event();
          while(ue.hasNextEvent() && total<150000) {
            ue.getNextEvent(e);total++;
            String pkg=e.getPackageName(); int type=e.getEventType();
            if(tracked.contains(pkg) && events.length()<1800 &&
              (type==UsageEvents.Event.ACTIVITY_RESUMED||type==UsageEvents.Event.ACTIVITY_PAUSED)) {
              events.put(new JSONObject().put("package",pkg).put("timeEpochMs",e.getTimeStamp())
                .put("eventType",type==UsageEvents.Event.ACTIVITY_RESUMED?"ABRIU_OU_VOLTOU":"SAIU_OU_PAUSOU"));
            }
          }
          truncated=ue.hasNextEvent() || events.length()>=1800;
          diag.put("state",total==0?"SEM_EVENTOS_VISIVEIS":"DISPONIVEL");
        }
      }catch(Exception e) {diag.put("state","CONSULTA_RESTRITA").put("errorCategory",e.getClass().getSimpleName());}
    }
    diag.put("totalSystemEventsExamined",total).put("truncated",truncated)
      .put("warning","Sem eventos nao significa bypass ou exclusao de logs.");
    data.put("usageDiagnostics",diag).put("usageAccessGranted",permission()).put("usageEvents",events);
    JSONObject folder=new JSONObject().put("state",treeUri.isEmpty()?"SEM_PASTA_SELECIONADA":"AGUARDANDO");
    if(!treeUri.isEmpty()) {
      try {
        HashMap<String,String> current=new HashMap<>();
        boolean complete=walk(Uri.parse(treeUri),files,current,folder);
        if(complete) {
          compare(current,changes);
          folder.put("comparisonState","COMPARACAO_OU_BASELINE");
        }else folder.put("comparisonState","IGNORADA_POR_ESCOPO_INCOMPLETO");
      }catch(Exception ex) {
        folder.put("state","SEM_ACESSO");
        folder.put("errorCategory",ex.getClass().getSimpleName());
      }
    }
    data.put("folderStatus",folder).put("relevantFileMetadata",files).put("inventoryChanges",changes);
    int missing=0;
    for(int i=0;i<changes.length();i++)if("AUSENTE".equals(changes.getJSONObject(i).optString("category")))missing++;
    data.put("summary",new JSONObject().put("targetUsageEvents",events.length())
      .put("systemEventsExamined",total).put("relevantFiles",files.length())
      .put("missingSinceLastScan",missing));
    data.put("interpretations",new JSONArray()
      .put("Somente perfis e eventos visiveis ao app; clones podem estar em perfis separados.")
      .put("Sem dados nao indica logs apagados ou bypass.")
      .put("Pasta crash antiga nao comprova fraude.")
      .put("Arquivos ausentes podem ter sido movidos ou tornado-se inacessiveis.")
      .put("O scanner nao acessa dados privados de outros aplicativos."));
    return data;
  }
  private boolean relevant(String name) {
    String s=name.toLowerCase(Locale.ROOT);
    return s.contains("delta")||s.contains("roblox")||s.contains("executor")
      ||s.contains("script")||s.contains("crash")||s.contains("zarchiver")
      ||s.endsWith(".lua")||s.endsWith(".luau")||s.endsWith(".apk");
  }
  private static class Item {
    String id,path;int depth;
    Item(String id,String path,int depth){this.id=id;this.path=path;this.depth=depth;}
  }
  private boolean walk(Uri tree,JSONArray out,Map<String,String> snapshot,JSONObject status) throws Exception {
    ArrayDeque<Item> queue=new ArrayDeque<>();
    queue.add(new Item(DocumentsContract.getTreeDocumentId(tree),"",0));
    int examined=0,unreadable=0;boolean deep=false;
    while(!queue.isEmpty() && examined<MAX_NODES) {
      Item cur=queue.removeFirst();
      Uri uri=DocumentsContract.buildChildDocumentsUriUsingTree(tree,cur.id);
      String[] cols={DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_LAST_MODIFIED};
      try(Cursor c=getContentResolver().query(uri,cols,null,null,null)) {
        if(c==null){unreadable++;continue;}
        int id=c.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID);
        int nm=c.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
        int mt=c.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE);
        int sz=c.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
        int lm=c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED);
        while(c.moveToNext() && examined<MAX_NODES) {
          examined++;
          String name=c.getString(nm), docId=c.getString(id),mime=c.getString(mt);
          long size=c.isNull(sz)?-1:c.getLong(sz),modified=c.isNull(lm)?0:c.getLong(lm);
          if(name==null || docId==null)continue;
          String path=cur.path+"/"+name;
          boolean directory=DocumentsContract.Document.MIME_TYPE_DIR.equals(mime);
          if(relevant(path) && out.length()<400) {
            out.put(new JSONObject().put("path",path).put("sizeBytes",size)
              .put("modifiedEpochMs",modified).put("directory",directory));
            snapshot.put(path,modified+":"+size+":"+directory);
          }
          if(directory) {
            if(cur.depth<5) queue.add(new Item(docId,path,cur.depth+1));
            else deep=true;
          }
        }
      }catch(Exception e){unreadable++;}
    }
    boolean complete=queue.isEmpty()&&examined<MAX_NODES&&unreadable==0&&!deep&&out.length()<400;
    status.put("state",complete?"ACESSIVEL":"PARCIAL");
    status.put("itemsExamined",examined).put("unreadableSubfolders",unreadable)
      .put("truncated",!queue.isEmpty()||examined>=MAX_NODES)
      .put("snapshotComparable",complete);
    return complete;
  }
  private void compare(Map<String,String> current,JSONArray diff) throws Exception {
    File f=new File(getFilesDir(),"snapshot.json");
    JSONObject old=null;
    try {old=new JSONObject(read(f));}catch(Exception ignored){}
    if(old!=null && treeUri.equals(old.optString("tree"))) {
      JSONObject items=old.optJSONObject("items");
      if(items!=null) {
        Iterator<String> keys=items.keys();
        while(keys.hasNext()) {
          String key=keys.next();
          if(!current.containsKey(key))diff.put(new JSONObject().put("category","AUSENTE").put("path",key));
          else if(!current.get(key).equals(items.optString(key)))
            diff.put(new JSONObject().put("category","ALTERADO").put("path",key));
        }
        for(String key:current.keySet())if(!items.has(key))
          diff.put(new JSONObject().put("category","NOVO").put("path",key));
      }
    }
    JSONObject j=new JSONObject();
    for(Map.Entry<String,String> e:current.entrySet())j.put(e.getKey(),e.getValue());
    try(OutputStream out=new FileOutputStream(f)){
      out.write(new JSONObject().put("tree",treeUri).put("items",j).toString().getBytes(StandardCharsets.UTF_8));
    }
  }
  private static String read(File f) throws IOException {
    try(InputStream in=new FileInputStream(f);ByteArrayOutputStream out=new ByteArrayOutputStream()){
      byte[] b=new byte[4096];int n;
      while((n=in.read(b))!=-1)out.write(b,0,n);
      return out.toString("UTF-8");
    }
  }
}