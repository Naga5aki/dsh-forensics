"""Executed by python3 -I -B inside the existing no-network, single-input WSL sandbox."""
import json,os,sys,subprocess
from pathlib import Path
command,file,argument,sector=sys.argv[1:5]
assert file.startswith('/evidence/') and Path(file).parent==Path('/evidence') and Path(file).is_file()
if len(sys.argv)>5:
    import hashlib
    with open(file,'rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=sys.argv[5]:
            raise ValueError('incomplete read-only input')
allowed={
    'readelf':['readelf','--file-header',file],
    'rabin2':['rabin2','-I',file],
    'strings':['strings','-a','-t','d','-n','6',file],
    'binwalk':['binwalk','--signature',file],
    'apk_list':['aapt','list',file],
    'sqlite_cli':['sqlite3','-batch','-readonly','-safe',file,"SELECT type, name FROM sqlite_schema WHERE type IN ('table','view') ORDER BY name LIMIT 500"],
    'rg':['rg','--no-config','--line-number','--max-count','200','--max-columns','2048','--fixed-strings','--',argument,file],
}
if command=='istat':
    if not argument.isdigit() or not 0<=int(argument)<=2**63-1 or not sector.isdigit():raise ValueError('inode or sector')
    allowed['istat']=['istat','-o',sector,file,argument]
if command=='yara':
    rule='''rule DSH_PNG { condition: uint32be(0)==0x89504e47 and uint32be(4)==0x0d0a1a0a }
rule DSH_PDF { condition: uint32be(0)==0x25504446 }
rule DSH_ELF { condition: uint32be(0)==0x7f454c46 }
rule DSH_SQLITE { condition: uint32be(0)==0x53514c69 and uint32be(4)==0x74652066 }
rule DSH_EWF1 { condition: uint32be(0)==0x45564609 }
rule DSH_ZIP { condition: uint32be(0)==0x504b0304 }
'''
    Path('/tmp/signatures.yar').write_text(rule,encoding='ascii')
    allowed['yara']=['yara','/tmp/signatures.yar',file]
if command=='package_metadata':
    # Read the central directory only. The only payload we open is a small, unambiguous iOS Info.plist.
    import re,zipfile,plistlib,stat
    with zipfile.ZipFile(file) as z:
        infos=z.infolist()
        if len(infos)>100000:raise ValueError('excessive archive entries')
        if len(set(i.filename for i in infos))!=len(infos):raise ValueError('duplicate names')
        regular=[i for i in infos if not i.is_dir() and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG)]
        result={'program':'zipfile','files':len(regular),'directories':sum(i.is_dir() for i in infos)}
        if file.lower().endswith('.ipa'):
            candidates=[f for f in regular if re.fullmatch(r'Payload/[^/\\]+\.app/Info\.plist',f.filename)]
            if len(candidates)==1:
                x=candidates[0]
                if x.flag_bits&1 or max(x.compress_size,x.file_size)>2*1024**2:raise ValueError('invalid Info.plist')
                with z.open(x) as src:raw=src.read(2*1024**2+1)
                if len(raw)!=x.file_size:raise ValueError('Info.plist size')
                obj=plistlib.loads(raw)
                for field in ('CFBundleIdentifier','CFBundleShortVersionString','CFBundleVersion'):
                    value=obj.get(field) if isinstance(obj,dict) else None
                    if isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,239}',value):result[field]=value
        if file.lower().endswith('.apk') and sum(z.filename=='AndroidManifest.xml' for z in regular)==1:
            # APK resources are never installed or executed.
            p=subprocess.Popen(['aapt','dump','badging',file],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=dict(PATH='/usr/bin',HOME='/tmp',LANG='C.UTF-8',TZ='UTC'))
            lines=p.stdout.read(1024*1024+1)
            if len(lines)>1024*1024:p.kill()
            if p.wait(timeout=20)==0 and len(lines)<=1024*1024:
                matches=re.findall(r"^package:\s+name='([\w.]+)'\s+versionCode='([\d]+)'\s+versionName='([^'\r\n]{0,180})'",lines.decode('utf8','replace'),re.M|re.ASCII)
                if len(matches)==1:
                    result.update(dict(zip(('packageName','versionCode','versionName'),matches[0])))
                    result['program']='zipfile + aapt'
                    # Do not count implied compatibility grants or invent a zero for no output.
                    declared=[line for line in lines.decode('utf8','strict').splitlines()
                              if re.match(r'^uses-permission(?:-sdk-\d+)?:',line)]
                    names=[re.match(r"^[^:]+:\s+name='([\w.]+)'",line,re.ASCII) for line in declared]
                    if 0<len(names)<=4096 and all(names):
                        result['permissionNames']=sorted(x.group(1) for x in names)
                        result['permissionCount']=len(names)
        print(json.dumps(result,ensure_ascii=False))
    sys.exit(0)
if command=='eml':
    from email.parser import BytesParser
    from email.policy import default
    if os.path.getsize(file)>32*1024**2:raise ValueError('message too large')
    with open(file,'rb') as stream:msg=BytesParser(policy=default).parse(stream)
    parts=[]
    for part in msg.walk():
        if len(parts)>=200:raise ValueError('too many parts')
        parts.append({'type':part.get_content_type(),'name':part.get_filename(),'disposition':part.get_content_disposition()})
    print(json.dumps({'headers':{k:str(msg[k])[:4096] for k in ('Subject','Date','Message-ID','From','To') if msg[k] and len(msg.get_all(k,[]))==1 and len(str(msg[k]))<=4096},'parts':parts},ensure_ascii=False))
    sys.exit(0)
argv=allowed[command]
proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=dict(PATH='/usr/bin',HOME='/tmp',LANG='C.UTF-8',TZ='UTC'))
data=proc.stdout.read(1024*1024+1)
overflow=len(data)>1024*1024
if overflow:proc.kill()
code=proc.wait(timeout=25)
if code!=0 and not overflow and not (command=='rg' and code==1):raise RuntimeError('tool returned '+str(code))
print(json.dumps({'program':argv[0],'truncated':overflow,'text':data[:1024*1024].decode('utf-8','replace')},ensure_ascii=False))