import {isAbsolute} from 'node:path'
import {createRuntime} from './runtime.js'
import {makeCenterRoute} from './center.js'

export const name = 'dsh-forensics'
export const inject = ['connection','sessions','agentPresets','workingDirectory']
export const STATE_PATH = '/api/dsh-forensics/state'

import {reply} from './http.js'
import {listSkills,loadSkill} from './skill-catalog.js'
import {makeSkillsRoute} from './user-skills.js'

// Session headers store initial values. The active preset and directory are live projections.
export function scopeFor(ctx, sessionId) {
  const session = ctx.get('sessions').get(sessionId)
  if (!session || session.id !== sessionId) return null
  const preset = ctx.get('agentPresets').presetForSession(session)
  if (preset !== 'forensics' && preset !== 'forensics-review') return null
  const workspace = ctx.get('workingDirectory').get(session)
  if (typeof workspace !== 'string' || !isAbsolute(workspace)) return null
  return {session,preset,workspace}
}

const text = value => typeof value === 'string' ? value : ''

// Never forward arbitrary job payloads, filesystem locations or vendor diagnostics.
function snapshot({caseId,caseName,total,verified,answered,skillCount,rows,jobs,evidence}) {
  return {
    caseId,caseName,total,verified,answered,skillCount,
    rows:rows.map(({id,text:question,answer,basis,status,references=[]}) => ({
      id,text:question,answer:text(answer),basis:text(basis),status,
      references:references.map(({artifactId,quote}) => ({artifactId,quote}))
    })),
    jobs:jobs.map(({tool,jobId,status,at}) => ({tool,jobId,status,at})),
    evidence:evidence.map(({id,kind,size,sha256,hashMode}) => ({id,kind,size,sha256,...hashMode==='identity'?{hashMode}:{}}))
  }
}

export function makeStateRoute(ctx, runtime=createRuntime()) {
  const connection = ctx.get('connection')
  return {
    path:STATE_PATH,methods:['GET'],requestBody:'buffered',
    async fetch(request) {
      try {
        if (typeof connection.requestRejection !== 'function') return reply({error:'denied'},403)
        const rejection = connection.requestRejection(request)
        if (rejection !== undefined) return reply({error:'denied'},rejection === 401 ? 401 : 403)
        if (request.method !== 'GET') return reply({error:'read_only'},405)
        const params = new URL(request.url).searchParams
        const sessionId = params.get('sessionId')
        if (params.size !== 1 || !sessionId?.trim() || sessionId.length > 512 || sessionId.includes('\0')) {
          return reply({error:'bad_session'},400)
        }
        const initial = scopeFor(ctx,sessionId)
        if (!initial) return reply({error:'denied'},403)
        const data = await runtime.panel({sessionId,workspace:initial.workspace})
        const current = scopeFor(ctx,sessionId)
        if (!current || current.session !== initial.session || current.preset !== initial.preset ||
            current.workspace !== initial.workspace) return reply({error:'session_changed'},409)
        return reply(snapshot(data))
      } catch (error) {
        if (error?.code === 'NO_CASE' || error?.message?.startsWith('当前会话或工作区未绑定案件')) {
          return reply({error:'no_case'},404)
        }
        return reply({error:'unavailable'},503)
      }
    }
  }
}

export async function apply(ctx) {
  // DSH's exact Fetch registry owns disposal on profile unload and HMR.
  const runtime=createRuntime()
  const routes=ctx.get('connection').fetch
  const center=makeCenterRoute(ctx,runtime,scopeFor)
  await routes.register(makeStateRoute(ctx,runtime))
  await routes.register(center.route)
  await routes.register(makeSkillsRoute(ctx,{listSkills,loadSkill}))
  ctx.effect?.(()=>center.close,'forensics: stop local UI tasks')
}
