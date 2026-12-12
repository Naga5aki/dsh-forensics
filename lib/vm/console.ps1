# Windows Workstation console only. Never send global keyboard/mouse events.
param(
  [Parameter(Mandatory=$true)][ValidatePattern('^dfir-[a-f0-9-]{36}$')][string]$VmName,
  [Parameter(Mandatory=$true)][string]$VmwareExe,
  [Parameter(Mandatory=$true)][string]$OutputFile,
  [ValidateSet('capture','click','up','down','left','right','tab','pageup','pagedown')][string]$InputName='capture',
  [long]$ExpectedWindow=0,[int]$Width=0,[int]$Height=0,[int]$X=-1,[int]$Y=-1
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;
using System.Collections.Generic;
public static class DfirConsole {
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int l,t,r,b; }
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h,out Rect r);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder name,int n);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder name,int n);
  [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
  delegate bool EnumChild(IntPtr h,IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h,EnumChild f,IntPtr l);
  static void Require(bool ok){if(!ok)throw new InvalidOperationException("VM_CONSOLE_NOT_BOUND");}
  static uint Pid(IntPtr h){uint p;GetWindowThreadProcessId(h,out p);return p;}
  static IntPtr Select(string id,string exe,out Rect r){
    var main=GetForegroundWindow();
    Require(main!=IntPtr.Zero && !IsIconic(main));
    uint pid=Pid(main);
    using(var p=Process.GetProcessById((int)pid)){
      Require(String.Equals(Path.GetFullPath(p.MainModule.FileName),Path.GetFullPath(exe),StringComparison.OrdinalIgnoreCase));
    }
    var title=new StringBuilder(512);
    GetWindowText(main,title,title.Capacity);
    Require(title.ToString()==id+" - VMware Workstation" || title.ToString()==id+" - VMware Workstation Pro");
    var found=new List<IntPtr>();
    EnumChildWindows(main,delegate(IntPtr h,IntPtr unused){
      if(Pid(h)!=pid||!IsWindowVisible(h))return true;
      var name=new StringBuilder(120);
      GetClassName(h,name,name.Capacity);
      if(name.ToString()=="MKSEmbedded"||name.ToString()=="MKSEmbeddedWindow")found.Add(h);
      return true;
    },IntPtr.Zero);
    Require(found.Count==1 && GetForegroundWindow()==main);
    Require(GetClientRect(found[0],out r)&&r.r>=160&&r.b>=120&&r.r<=8192&&r.b<=8192);
    return found[0];
  }
  static void Send(IntPtr hwnd,uint message,int value,int pos){
    Require(PostMessage(hwnd,message,new IntPtr(value),new IntPtr(pos)));
  }
  public static long[] Run(string id,string exe,string file,string input,long expected,int w,int h,int x,int y){
    SetProcessDPIAware();
    Rect r;
    var target=Select(id,exe,out r);
    if(input!="capture"){
      Require(target.ToInt64()==expected&&r.r==w&&r.b==h);
      if(input=="click"){
        Require(x>=0&&x<w&&y>=0&&y<h);
        int pos=x+(y<<16);
        Send(target,0x200,0,pos);
        Send(target,0x201,1,pos);
        Send(target,0x202,0,pos);
      } else {
        var codes=new Dictionary<string,int>{{"tab",9},{"pageup",33},{"pagedown",34},{"left",37},{"up",38},{"right",39},{"down",40}};
        int code=codes[input];
        Send(target,0x100,code,1);
        Send(target,0x101,code,unchecked((int)0xc0000001));
      }
      System.Threading.Thread.Sleep(350);
      Require(Select(id,exe,out r)==target&&r.r==w&&r.b==h);
    }
    using(var image=new Bitmap(r.r,r.b)){
      using(var g=Graphics.FromImage(image)){
        var dc=g.GetHdc();
        try{Require(PrintWindow(target,dc,3));}finally{g.ReleaseHdc(dc);}
      }
      bool differs=false;
      for(int i=0;i<r.r&&!differs;i+=16)
        for(int j=0;j<r.b;j+=16)
          if(image.GetPixel(i,j)!=image.GetPixel(0,0)){differs=true;break;}
      Require(differs&&Select(id,exe,out r)==target);
      using(var stream=new FileStream(file,FileMode.CreateNew,FileAccess.Write))image.Save(stream,ImageFormat.Png);
    }
    return new long[]{target.ToInt64(),r.r,r.b};
  }
}
'@
$frame=[DfirConsole]::Run($VmName,$VmwareExe,$OutputFile,$InputName,$ExpectedWindow,$Width,$Height,$X,$Y)
@{window=[string]$frame[0];width=$frame[1];height=$frame[2]} | ConvertTo-Json -Compress
