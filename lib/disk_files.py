"""Narrow read-only filesystem queries. No password, token or private-key fields."""
import hashlib
import io
import ipaddress
import re
from datetime import timezone
from dissect.util.stream import RangeStream
from dissect.ntfs import NTFS
from dissect.regf.regf import RegistryHive

SYSTEM=r'Windows\System32\config\SYSTEM'
LOGS=r'Windows\System32\winevt\Logs'
CHANNELS={
 'Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx':{1149:'EventXML_Param3'},
 'Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx':{i:'EventXML_Address' for i in (21,22,24,25)}
}

def _payload(fs,path,limit):
    # Do not follow filesystem junctions or alternate data streams.
    obj=fs.mft.get(path)
    if not 0<obj.size()<=limit:raise ValueError('File outside bounded range')
    data=obj.open().read(obj.size())
    if len(data)!=obj.size():raise OSError('Unexpected file length')
    return data,{'path':path,'mftRecord':obj.segment,'length':len(data),'sha256':hashlib.sha256(data).hexdigest()}

def system_name(fs):
    data,evidence=_payload(fs,SYSTEM,128*1024**2)
    hive=RegistryHive(io.BytesIO(data))
    control=hive.open('Select').value('Current').value
    if not isinstance(control,int) or isinstance(control,bool) or not 1<=control<=999:raise ValueError('Control set')
    key='ControlSet%03d\\Control\\ComputerName\\ComputerName'%control
    name=hive.open(key).value('ComputerName').value
    if not isinstance(name,str) or not re.fullmatch(r'[\w.-]{1,64}',name):raise ValueError('Invalid hostname')
    result=dict(evidence,key=key,field='ComputerName',computerName=name)
    # This is the address leased to the subject, not the remote RDP client.
    # Retain only valid leases. Missing leases must not obscure host identity.
    leases=[]
    interface_key='ControlSet%03d\\Services\\Tcpip\\Parameters\\Interfaces'%control
    try:
        for i,nic in enumerate(hive.open(interface_key).subkeys()):
            if i>=128:raise ValueError('Too many interfaces')
            if not re.fullmatch(r'\{[0-9a-fA-F-]{36}\}',nic.name):continue
            values={v.name:v.value for v in nic.values() if v.name in ('DhcpIPAddress','LeaseObtainedTime','LeaseTerminatesTime','EnableDHCP','IPAddress')}
            if values.get('EnableDHCP')==0:
                static=values.get('IPAddress') or []
                if any(x and x!='0.0.0.0' for x in static):result['staticAddressPresent']=True
                continue
            ip=values.get('DhcpIPAddress')
            start,end=values.get('LeaseObtainedTime'),values.get('LeaseTerminatesTime')
            if not isinstance(ip,str) or ip in ('','0.0.0.0'):continue
            addr=ipaddress.IPv4Address(ip)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:continue
            if not all(isinstance(v,int) and not isinstance(v,bool) for v in (start,end)) or not 0<start<end<=0xffffffff:
                result['unboundedLease']=True
                continue
            leases.append(dict(key=interface_key+'\\'+nic.name,field='DhcpIPAddress',address=str(addr),start=int(start),end=int(end)))
        result['interfaceLeases']=leases
    except Exception as e:result['interfaceReadError']=type(e).__name__
    return result

def remote_sessions(fs):
    from dissect.eventlog.evtx import Evtx
    from datetime import datetime
    logs=[]
    auth=set()
    connected=set()
    for channel,needed in CHANNELS.items():
        item={'path':LOGS+'\\'+channel,'records':[]}
        try:
            data,origin=_payload(fs,item['path'],96*1024**2)
            item.update(origin)
            total=matches=0
            for e in Evtx(io.BytesIO(data)):
                total+=1
                if total>250000:raise ValueError('Too many events')
                try:code=int(e.get('EventID') or 0)
                except (ValueError,TypeError):continue
                if code not in needed:continue
                key=needed[code]
                address=str(e.get(key) or '').strip()
                try:ip=ipaddress.ip_address(address)
                except ValueError:continue
                ip=getattr(ip,'ipv4_mapped',None) or ip
                if ip.is_loopback or ip.is_unspecified or ip.is_multicast:continue
                at=e.get('TimeCreated_SystemTime')
                if not isinstance(at,datetime):
                    try:at=datetime.fromisoformat(str(at))
                    except (ValueError,TypeError):raise ValueError('event timestamp invalid')
                if at.tzinfo is None:raise ValueError('event timezone missing')
                at=at.astimezone(timezone.utc)
                row=dict(eventId=code,recordId=int(e['EventRecordID']),timeUtc=at.isoformat(),field=key,address=str(ip))
                matches+=1
                if len(item['records'])<256:item['records'].append(row)
                if code==1149:auth.add((str(ip),at))
                elif code in (21,25):connected.add((str(ip),at))
            item.update(eventsScanned=total,matchingEvents=matches,truncated=matches>256)
        except Exception as e:item['error']=type(e).__name__
        logs.append(item)
    # Correlate a source in two different channels. Avoid treating a disconnected
    # session or a successful authentication alone as a remote control session.
    common=set()
    from bisect import bisect_left
    from datetime import timedelta
    by_ip={}
    for ip,at in sorted(connected):by_ip.setdefault(ip,[]).append(at)
    for ip,at in sorted(auth):
        times=by_ip.get(ip,[])
        idx=bisect_left(times,at-timedelta(seconds=2))
        if idx<len(times) and times[idx]<=at+timedelta(seconds=90):common.add(ip)
    complete=all('error' not in log and not log.get('truncated') for log in logs)
    return dict(channels=logs,correlatedSources=sorted(common)[:256],complete=complete)

def systems(reader,layout,include_remote=False):
    entries=[]
    for row in layout['partitions']:
        if row['signature']!='NTFS':continue
        result={'partition':row['index'],'offsetBytes':row['offsetBytes']}
        try:
            fs=NTFS(RangeStream(reader,row['offsetBytes'],row['lengthBytes']))
            names=fs.mft.get(5).listdir(ignore_dos=True)
            if not any(name.casefold()=='windows' for name in names):
                result['windowsDirectory']=False
            else:
                result.update(windowsDirectory=True,system=system_name(fs))
                if include_remote:result['remoteDesktop']=remote_sessions(fs)
        except Exception as e:result['error']=type(e).__name__
        entries.append(result)
    return entries