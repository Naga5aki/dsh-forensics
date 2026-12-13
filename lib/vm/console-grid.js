// Supplemental fixed-grid reader for the Linux verifier's 8x16 text console.
// Values are SHA-256 fingerprints of individual thresholded character cells
// observed in ordinary boot messages and fixed field labels. No case strings,
// expected answers or per-run images are used for character recognition.
import {createHash} from 'node:crypto'
import {inflateSync,crc32} from 'node:zlib'

const known={
  "0": "c45a06b9d41a45389ea3436205bb7a76dfae4bcd2f4e447b1938a77a39710b0f",
  "1": "285d11a4d9afb9fff7fb35dbb99c277700ec4fa14b473a22a02dcd8ca793916e",
  "2": "5b1d52202a812516b89d3b5fed05d8a6417e674a8c3ed8aa14144b815e7ec938",
  "3": "57a8a535edb9e7558591939eaa1cbfe1397e85fc5a2f088d0d2ca561f45d225c",
  "4": "e82b8790ac3b81e84f9e1e5b6c97365eddce4ca9a7b5db3f083670a1656e83b4",
  "5": "51475db1b75758f71d883900c283a94a468958834bd779b7d23d66fd46be4b0e",
  "6": "7bf094390862a7e0dde3bf85e1aa7cbbd02d292fdaaac49d753846c143832a93",
  "7": "936bb7afbcb286324dbe9562365335197fd12f2593e91194fc50f872496e1503",
  "8": "b8591164f87ab3157286b17262e01086dae804dd3ebd26a6b84dfc6787ac7c89",
  "9": "2d122d2cb635cd32269da18e0dad9e88f7992fc3f7f6b42e70d73db015e3c553",
  " ": "374708fff7719dd5979ec875d56cd2286f6d3cf7ec317a3b25632aab28ec37bb",
  "-": "bc1af0344abf63661778ed1c46e4bf5dcfff97d5835270073c4f5399a72d9d89",
  "A": "db27b0922ad8e56872a7905146006f7a505281be54d5f81cb1c614f8210ab745",
  "D": "02ca12bdec738a866e16c82b1ff0aaf5c1a163ffb7c303ccc4f5a25975b13387",
  "H": "efcc60a1c8ba1b2ffb4a693aec93fcb410b23f729ccec0fd3cdd39f2b6770aee",
  "I": "1e878bb2329b7c324fe9ad0c4a48a56677355409ce7e2bc2d95ee86912ef9077",
  "P": "1131f55c37817ddf1a677772a0750162b8f3b8abaa32e4b647d3b24a6161193a",
  "R": "76df97b0cb272d9aa1fc8998d1a989a42b81fcb9b5186fd6c9dc3c8a62b9e68c",
  "S": "be0a65109e8d96417481a295ceb3f8579ea374161398f7aad1b2bccab47ad70d",
  "(": "12f3e737e9cd29fd1a68354042d25b1300326b22d7970be9ea99496d6dd9d2f5",
  ")": "0962b5c17bc94d40690b472d75d5a89e9258e6d2e63dbc94b928950d1d981663",
  "L": "9f009d98988500ef8383fa9933a601ba160a99514e329be4933073879b5f4e44",
  "E": "66b6c39b7cd8ac8c4cf87bc6969b8042b198e761ac379dd7ec00ebaf7df93c0f",
  "N": "cd03fe5616c086b0ca16810be62581650bd9ada64f8681953c401a859afecb97",
  "U": "8b509e6dc4aa24e3e006bfbdeb28b1b342678d1e1114e4e07d52360f83f7ba04",
  "[": "1248182fcf79e799d86ac156c2b9d6c97bf4b9ab3d6f7231fdb7dd4de680ac91",
  "a": "162855261750fbf81c81830e37531e1fce18696fbd12d35b4eab46696e6c87da",
  "b": "2a67f8a13a335d55bb872f20a5a612c2539ac0ffc80d992083a0f19547ff737c",
  "c": "41e8e4f3f01ed0a3b42ec6755b2efce626949fa005c9b62fcc93024c7214921f",
  "d": "9cabcd269a811e0f2921c3d6bfd5478346b1347049fd7d3d11d366d96eaf2f08",
  "e": "cedde8f2177090174777a6a6c71c2a2c4c03a5d317b44b67bcf65b569668aa65",
  "f": "0b49d27ece08e9be2f43df96a2b65c80524a1e7b932be7292244a3d7fb688ed4",
  "i": "d9e470af944002c66dbaf356ee43796f1120fb463f937fb559ab0d1ea3d45b58",
  "l": "0be2541a089590bd48957e667affd88303476bbb7c0b92ddc73e12e9d0e0fc07",
  "m": "c5593647b71c26fea2688741171089d7d4a19e992eddd0138e1038153df7e1d3",
  "n": "ad3ee27348a99c7a0e534e5fc9249086b07f7e135c096cd59f3232e15792efd6",
  "o": "4b968c6b08699ecaddd5aefb8f946577585474cb7bbdb89478bbe1c38a6adbdd",
  "r": "c0e6a6dd0aad82fb1796d583d12b8f8b6ccad32d620d8225efa9ef319924e2ee",
  "s": "660e054c0e5c667b6e85ca6f5ec4a7c9304b4e7ee252e0c6363b5dc98bc72280",
  "t": "6595a07b945a6fdf4e4191372d13b7e61ed66f79bd5975e4df4d24ca9c6f2f3b",
  "v": "7c08a11d6c7d70bec250c78b40047486110014b88b45958d4aa8d9851b9a736f"
}
const chars=new Map(Object.entries(known).map(([key,value])=>[value,key]))
const pixelHash=cell=>createHash('sha256').update(cell).digest('hex')

function textRows(image){
  if(!Buffer.isBuffer(image)||image.length>16*1024**2||image.length<70||
     image.toString('hex',0,8)!=='89504e470d0a1a0a'||image.readUInt32BE(8)!==13||
     image.toString('ascii',12,16)!=='IHDR'||image.toString('hex',24,29)!=='0802000000')return []
  const width=image.readUInt32BE(16),height=image.readUInt32BE(20)
  if(width<512||width>2560||height<64||height>1600||width%8)return []
  const data=[]
  let p=8,end=false
  for(let n=0;n<4096&&p+12<=image.length;n++){
    const size=image.readUInt32BE(p)
    if(p+12+size>image.length||crc32(image.subarray(p+4,p+8+size))!==image.readUInt32BE(p+8+size))return []
    const type=image.toString('ascii',p+4,p+8)
    if(type==='IDAT')data.push(image.subarray(p+8,p+8+size))
    p+=12+size
    if(type==='IEND'){end=size===0&&p===image.length;break}
  }
  if(!end||!data.length)return []
  const stride=width*3+1
  const raw=inflateSync(Buffer.concat(data),{maxOutputLength:stride*height})
  if(raw.length!==stride*height)return []
  const lines=[]
  for(let row=0;row+16<=height;row+=16){
    const cells=Buffer.alloc(width*2)
    for(let y=0;y<16;y++){
      let offset=(row+y)*stride
      const filter=raw[offset++]
      if(filter!==0&&filter!==1)return []
      let r=0,g=0,b=0
      for(let x=0;x<width;x++){
        r=(raw[offset++]+r*filter)&255
        g=(raw[offset++]+g*filter)&255
        b=(raw[offset++]+b*filter)&255
        if(r!==g||g!==b)return []
        if(r>=100)cells[(x>>3)*16+y]|=128>>(x%8)
      }
    }
    let line=''
    for(let i=0;i<cells.length;i+=16)line+=chars.get(pixelHash(cells.subarray(i,i+16)))??'?'
    lines.push(line.trimEnd())
  }
  return lines
}

// Do not expose arbitrary console text or derive a missing digit from a digest.
// Repeated labels, unknown glyphs or partial fields cannot produce a match.
export function verifierFields(png){
  let rows
  try{rows=textRows(png)}catch{return {}}
  if(!rows.some(x=>x.startsWith('DSH offline verifier ')))return {}
  const result={}
  const arrays=rows.filter(x=>x.startsWith('RAID '))
  const type=arrays.length===1&&arrays[0].match(/^(RAID [0-9]{1,2}) +members +\[/)?.[1]
  if(type)result.raidLevel=type
  const power=rows.filter(x=>/^P[0-9]+ +(?:S[12]|UL)SUSPEND(?: |$)/.test(x))
  if(power.length===1){
    const row=power[0].match(/^P([1-9][0-9]{0,5}) +((?:S[12]|UL)SUSPEND) +(Hibernate \(S4\))$/)
    if(row)result.power={index:Number(row[1]),signature:row[2],state:row[3]}
  }
  const digest=rows.filter(x=>x==='Partition SHA-256')
  if(digest.length===1){
    const hash=rows[rows.indexOf(digest[0])+1]
    if(/^[a-f0-9]{64}$/.test(hash))result.partitionSha256=hash
  }
  return result
}

export function crossCheckConsole(analysis,output,fields){
  if(analysis.type!=='offline_verifier'||!output)return analysis
  const arrays=output.layout?.arrays?.filter(a=>a.complete&&a.type)||[]
  const power=output.layout?.partitions?.filter(p=>p.swap?.state)||[]
  const expected={raidLevel:arrays.length===1?arrays[0].type:null,partitionSha256:output.digest?.sha256}
  return {...analysis,checks:analysis.checks.map(check=>{
    if(check.key==='powerState'){
      const part=power.length===1?power[0]:null
      const row=fields.power
      if(check.state==='different'||!row||!part?.swap.signature||!Number.isInteger(part.index))return check
      const matches=row.index===part.index&&row.signature===part.swap.signature&&row.state===part.swap.state
      return {key:check.key,state:matches?'match':'different',reader:'console-8x16',tesseractState:check.state,
        ...(matches?{value:row.state}:{})}
    }
    if(!Object.hasOwn(expected,check.key)||!fields[check.key]||!expected[check.key])return check
    const matches=fields[check.key]===expected[check.key]
    return {key:check.key,state:matches?'match':'different',reader:'console-8x16',tesseractState:check.state,
      ...(matches?{value:fields[check.key]}:{})}
  })}
}
