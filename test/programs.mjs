// Optional program locations for integration tests. Never copy evidence or case bindings.
import {readFileSync} from 'node:fs'
const path=process.env.DFIR_TEST_PROGRAMS
const input=path?JSON.parse(readFileSync(path,'utf8').replace(/^\uFEFF/,'')):{}
export const programs={
  executables:input.executables??{},
  vendors:{paths:input.vendors?.paths??{}}
}