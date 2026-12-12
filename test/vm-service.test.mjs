import {test} from 'node:test'
import assert from 'node:assert/strict'
import {join,resolve} from 'node:path'
import {matchMaster} from '../lib/vm/runtime.js'
test('BootMagix: require correct executable or the actual same-install product parent of a protected process',()=>{
 const app=resolve('Honglian/BootMagixV4')
 const target=join(app,'bootmagix_master.exe'),parent=join(app,'bootmagix_master_user.exe')
 const a={Name:'bootmagix_master.exe',ExecutablePath:null,ProcessId:712,ParentProcessId:22}
 const b={Name:'bootmagix_master_user.exe',ExecutablePath:parent,ProcessId:22,ParentProcessId:18}
 assert.equal(matchMaster([a,b],target),'installed_parent')
 assert.equal(matchMaster([{...a,ExecutablePath:target}],target),'exact_path')
 for(const rows of [[a],[b],[a,{...b,ProcessId:11}],[a,{...b,ExecutablePath:resolve('other',b.Name)}],[{...a,ExecutablePath:resolve('wrong.exe')},b],[{...a,Name:'master.exe'},b]]){
  assert.equal(matchMaster(rows,target),null)
 }
})