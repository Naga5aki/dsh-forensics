import {crc32,deflateSync} from 'node:zlib'
function zip(entry,content) {
  const name=Buffer.from(entry),data=Buffer.from(content)
  const head=Buffer.alloc(30),central=Buffer.alloc(46),end=Buffer.alloc(22)
  head.writeUInt32LE(0x04034b50)
  head.writeUInt16LE(20,4)
  head.writeUInt16LE(0x800,6) // UTF-8 file names in both local and central records
  head.writeUInt16LE(0x5821,12)
  head.writeUInt32LE(crc32(data),14)
  head.writeUInt32LE(data.length,18)
  head.writeUInt32LE(data.length,22)
  head.writeUInt16LE(name.length,26)
  central.writeUInt32LE(0x02014b50)
  central.writeUInt16LE(20,4)
  head.copy(central,6,4)
  end.writeUInt32LE(0x06054b50)
  end.writeUInt16LE(1,8)
  end.writeUInt16LE(1,10)
  end.writeUInt32LE(central.length+name.length,12)
  end.writeUInt32LE(head.length+name.length+data.length,16)
  return Buffer.concat([head,name,data,central,name,end])
}

// Classic PCAP with two offline UDP records using documentation addresses.
function pcap() {
  const global=Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000','hex')
  const packet=source=>{
    const eth=Buffer.from('0200000000010200000000020800','hex')
    const ip=Buffer.from('4500001c0001000040110000c0000200c6336407','hex')
    ip[15]=source
    let sum=0
    for(let i=0;i<20;i+=2)sum+=ip.readUInt16BE(i)
    while(sum>0xffff)sum=(sum>>>16)+(sum&0xffff)
    ip.writeUInt16BE(0xffff-sum,10)
    const frame=Buffer.concat([eth,ip,Buffer.from('d001d00200080000','hex'),Buffer.alloc(18)])
    const record=Buffer.alloc(16)
    record.writeUInt32LE(1700000000+source)
    record.writeUInt32LE(frame.length,8)
    record.writeUInt32LE(frame.length,12)
    return Buffer.concat([record,frame])
  }
  return Buffer.concat([global,packet(3),packet(4)])
}

function disk() {
  const image=Buffer.alloc(512*8192)
  image[446]=0x80
  image[450]=0x83
  image.writeUInt32LE(2048,454)
  image.writeUInt32LE(4096,458)
  image.writeUInt16LE(0xaa55,510)
  return image
}

function pdf() {
  const text='BT /F1 20 Tf 32 128 Td (DSH TEST 123) Tj ET\n'
  const objects=[
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 320 160] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    '<< /Length '+text.length+' >>\nstream\n'+text+'endstream'
  ]
  let body='%PDF-1.4\n',xref='xref\n0 6\n0000000000 65535 f \n'
  objects.forEach((o,i)=>{
    xref+=String(body.length).padStart(10,'0')+' 00000 n \n'
    body+=(i+1)+' 0 obj\n'+o+'\nendobj\n'
  })
  return Buffer.from(body+xref+'trailer\n<< /Root 1 0 R /Size 6 >>\nstartxref\n'+body.length+'\n%%EOF\n')
}

function png() {
  const chunk=(type,bytes)=>{
    const result=Buffer.alloc(bytes.length+12)
    result.writeUInt32BE(bytes.length)
    result.write(type,4)
    bytes.copy(result,8)
    result.writeUInt32BE(crc32(result.subarray(4,-4)),result.length-4)
    return result
  }
  const glyphs={T:[31,4,4,4,4,4,4],E:[31,16,16,30,16,16,31],S:[15,16,16,14,1,1,30],
    1:[4,12,4,4,4,4,14],2:[14,17,1,2,4,8,31],3:[14,17,1,6,1,17,14]}
  const width=400,height=112,header=Buffer.alloc(13),pixels=Buffer.alloc((width+1)*height,255)
  header.writeUInt32BE(width)
  header.writeUInt32BE(height,4)
  header[8]=8
  for(let y=0;y<height;y++)pixels[y*(width+1)]=0
  Array.from('TEST 123').forEach((letter,i)=>{
    glyphs[letter]?.forEach((row,y)=>{
      for(let x=0;x<5;x++)if(row&(16>>x))for(let dy=0;dy<6;dy++){
        const start=(32+y*6+dy)*(width+1)+1+38+i*42+x*6
        pixels.fill(0,start,start+6)
      }
    })
  })
  return Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'),chunk('IHDR',header),chunk('IDAT',deflateSync(pixels)),chunk('IEND',Buffer.alloc(0))])
}


export {zip,pcap,png,pdf,disk}
