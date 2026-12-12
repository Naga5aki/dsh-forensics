"""Bounded read-only filesystem summary for EWF-backed NTFS and ext volumes."""
import itertools
import stat
from dissect.util.stream import RangeStream
from ewf_reader import classify,read_at

def filesystem(reader,layout,spec):
    sector=spec.get('sector',0)
    idx=spec.get('partition')
    parts=layout['partitions']
    if idx is not None and 'sector' in spec:raise ValueError('Select a partition or sector')
    if parts or idx is not None or sector:
        selected=[p for p in parts if p['index']==idx] if idx is not None else [p for p in parts if p['start']==sector]
        if len(selected)!=1:raise ValueError('Select the partition index or its first sector')
        start,total=selected[0]['offsetBytes'],selected[0]['lengthBytes']
    else:
        start,total=0,reader.size
    sig=classify(read_at(reader,start,min(8192,total)))
    stream=RangeStream(reader,start,total)
    result=dict(offsetBytes=start,lengthBytes=total,signature=sig)
    if sig=='NTFS':
        from dissect.ntfs import NTFS
        fs=NTFS(stream)
        result.update(label=fs.volume_name or '',serial=str(fs.serial),clusterBytes=fs.cluster_size,sectorBytes=fs.sector_size)
        rows=({'name':n.attribute.file_name} for n in fs.mft.get(5).iterdir(ignore_dos=True))
    elif sig=='ext':
        from dissect.extfs.extfs import ExtFS
        fs=ExtFS(stream)
        if fs.block_size*fs.block_count>total:raise ValueError('Ext volume outside selected partition')
        result.update(label=fs.volume_name,uuid=str(fs.uuid),blockBytes=fs.block_size,blockCount=fs.block_count)
        rows=({'name':n.filename,'inode':n.inum,'directory':n.filetype==stat.S_IFDIR} for n in fs.root.iterdir() if n.filename not in ['.','..'])
    else:raise ValueError('Unsupported filesystem')
    if spec['action']=='fls':
        offset=spec['offset']
        limit=spec['limit']
        data=list(itertools.islice(rows,offset,offset+limit+1))
        result.update(entries=data[:limit],offset=offset,nextOffset=offset+limit if len(data)>limit else None)
    return result