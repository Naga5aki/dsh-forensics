"""Fixed non-interactive collector for the separately built DSH verification disk.
No guest logins, network, general-purpose command input, mounts or writes to subject disks.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'dfir-parsers.zip')]
from disk_probe import Raw,inspect,digest_partition

def say(text):
    # Render only locally constructed ASCII messages, no raw evidence or terminal escapes.
    with open('/dev/tty1','w',encoding='ascii',errors='replace') as screen:
        screen.write(''.join(c if 32<=ord(c)<=126 or c=='\n' else '?' for c in text)+'\n')
        screen.flush()

def serial(kind,**data):
    msg=dict(version=1,event=kind,**data)
    raw=json.dumps(msg,ensure_ascii=True,separators=(',',':')).encode('ascii')
    if len(raw)>262144:raise ValueError('serial record limit')
    enc=base64.b64encode(raw)
    with open('/dev/ttyS0','wb',buffering=0) as stream:
        payload=b'\nDSH1|'+enc+b'|'+hashlib.sha256(raw).hexdigest().encode('ascii')+b'\n'
        done=0
        while done<len(payload):
            n=stream.write(payload[done:])
            if not n:raise OSError('serial write')
            done+=n

def command(cmd,timeout=20):
    return subprocess.run(cmd,timeout=timeout,capture_output=True,check=True,text=True,encoding='utf-8',errors='replace',env={'LC_ALL':'C','PATH':'/usr/bin:/usr/sbin'}).stdout.strip()

def readonly(path):
    command(['/usr/sbin/blockdev','--setro',path])
    if command(['/usr/sbin/blockdev','--getro',path])!='1':raise OSError('subject not read-only')

def identify():
    for attempt in range(90):
        # The job disk is a fixed 2 MiB, created by the host on the second SATA slot.
        # Its content has no guest commands or expected answers.
        for b in sorted(Path('/sys/class/block').glob('sd?')):
            if (b/'size').read_text().strip()!='4096':continue
            with open('/dev/'+b.name,'rb') as f:packet=f.read(4096).rstrip(b'\0')
            if not packet.startswith(b'DSH-JOB-V1\n'):continue
            job=json.loads(packet[11:])
            if set(job)!={'nonce','mediaBytes','hashPartition','diskTag'}:raise ValueError('request fields')
            if not re.fullmatch(r'[a-f0-9]{32}',job['nonce']) or not re.fullmatch(r'[a-f0-9]{64}',job['diskTag']):raise ValueError('request identity')
            if type(job['hashPartition']) is not int or not 0<=job['hashPartition']<=4096:raise ValueError('hash selector')
            for item in sorted(Path('/sys/class/block').glob('nvme*n*')):
                if not re.fullmatch('nvme[0-9]+n[0-9]+',item.name):continue
                if int((item/'size').read_text())*512!=job['mediaBytes']:continue
                dev='/dev/'+item.name
                readonly(dev)
                with open(dev,'rb') as f:
                    if hashlib.sha256(f.read(65536)).hexdigest()!=job['diskTag']:continue
                return job,dev,int((item/'queue'/'logical_block_size').read_text())
        if attempt%15==0:serial('waiting',seconds=attempt,disks=[b.name for b in Path('/sys/class/block').iterdir() if b.name.startswith(('sd','nvme'))][:32])
        time.sleep(1)
    raise OSError('target missing')

def volume_probe(dev,layout):
    rows=[]
    for p in layout['partitions'][:128]:
        if not (p.get('swap') or p.get('md') or p['signature']=='NTFS'):continue
        path=dev+'p'+str(p['index'])
        row={'index':p['index']}
        try:
            b=Path('/sys/class/block')/Path(path).name
            if int((b/'start').read_text())*512!=p['offsetBytes'] or int((b/'size').read_text())*512!=p['lengthBytes']:
                raise ValueError('kernel partition boundaries')
            readonly(path)
            result=command(['/usr/sbin/blkid','-p','-o','export',path])
            row.update({k:v for k,v in (s.split('=',1) for s in result.splitlines() if '=' in s) if k in ('TYPE','VERSION','UUID','UUID_SUB','USAGE')})
            row['kernelReadOnly']=True
        except Exception as e:row['error']=type(e).__name__
        rows.append(row)
    return rows

def main():
    serial('boot',kernel=os.uname().release,bootId=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    say('DSH offline verifier | looking for a read-only subject')
    job,dev,sector=identify()
    nonce=job['nonce']
    serial('bound',nonce=nonce,diskTag=job['diskTag'],device=dev,mediaBytes=job['mediaBytes'],readOnly=True)
    say('DSH offline verifier   '+nonce[:12]+'   '+dev+'   READ ONLY')
    with Raw(dev,sector,job['mediaBytes']) as reader:
        layout=inspect(reader)
        if len(layout['partitions'])>128:raise ValueError('partition cap')
        probes=volume_probe(dev,layout)
        serial('layout',nonce=nonce,layout=layout,linuxBlkid=probes)
        say('Partition table  '+layout['scheme']+'   partitions  '+str(len(layout['partitions'])))
        for p in layout['partitions']:
            if p.get('swap',{}).get('state'):
                say('P'+str(p['index'])+'   '+p['swap']['signature']+'   '+p['swap']['state'])
        for a in layout['arrays']:
            if a.get('type'):say(a['type']+'  members '+str(a['partitions'])+'  chunk '+str(a['chunkBytes']))
        try:
            from disk_files import systems
            results=systems(reader,layout,include_remote=True)
            serial('systems',nonce=nonce,systems=results)
            for entry in results:
                if not entry.get('system'):continue
                say('P'+str(entry['partition'])+'   ComputerName   '+entry['system']['computerName'])
                for ip in entry.get('remoteDesktop',{}).get('correlatedSources',[])[:6]:say('Correlated remote desktop source   '+ip)
        except Exception as e:
            serial('warning',nonce=nonce,stage='systems',reason=type(e).__name__,module=getattr(e,'name',''))
            say('System parser unavailable   '+type(e).__name__)
        if job['hashPartition']:
            index=job['hashPartition']
            say('SHA-256   processing full partition P'+str(index))
            serial('hashing',nonce=nonce,index=index)
            result=digest_partition(reader,layout,index,lambda n,size:serial('progress',nonce=nonce,processed=n,size=size))
            serial('digest',nonce=nonce,digest=result)
            say('Partition SHA-256\n'+result['sha256'])
    say('Collected. Power off in 40 seconds.')
    serial('complete',nonce=nonce)
    time.sleep(40)

if __name__=='__main__':
    try:main()
    except Exception as e:
        try:
            serial('error',reason=type(e).__name__,line=sys.exc_info()[2].tb_lineno)
            say('Verifier error   '+type(e).__name__)
            time.sleep(20)
        except Exception:pass