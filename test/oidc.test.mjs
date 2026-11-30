import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import test from 'node:test'
import { createTurnkey } from '../dist/index.js'
import { createOidcLogin } from '../dist/oidc.js'
import { backends, PERMISSIONS } from './helpers.mjs'

test('native OIDC guard preserves path and query and offers a manual retry', async t => {
  const database = await backends.find(db => db.name === 'sqlite').open()
  const tk = await createTurnkey({ db: database.driver, permissions: PERMISSIONS, purgeIntervalMs: false })
  t.after(async () => { await tk.close(); await database.close() })
  const issuer = 'https://identity.example.test'
  const callback = 'https://app.example.test/login/callback'
  const realFetch = globalThis.fetch
  t.mock.method(globalThis, 'fetch', (input, init) => {
    const url = new URL(String(input))
    if (url.origin !== issuer) return realFetch(input, init)
    assert.equal(url.pathname, '/.well-known/openid-configuration')
    return Response.json({ issuer, authorization_endpoint: issuer + '/authorize',
      token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks' })
  })
  const cookie = { name: '__Host-app_session' }
  const login = createOidcLogin(tk, { issuer, callback, clientId: 'app',
    clientSecret: 'fixture', subject: 'owner', grants: ['read:*'], cookie })
  const server = createServer(async (req, res) => {
    if (await login.callback(req, res)) return
    if (req.url === '/api') return res.writeHead(401).end()
    if (await login.protect(req, res)) return
    res.end('app')
  }).listen(0, '127.0.0.1')
  t.after(() => server.close())
  await once(server, 'listening')
  const base = 'http://127.0.0.1:' + server.address().port
  const request = (url, headers) => fetch(base + url, { redirect: 'manual', headers })

  assert.equal((await request('/api')).status, 401)
  const start = await request('/projects/example?x=1&y=2#/old')
  assert.equal(start.status, 303)
  const location = start.headers.get('location')
  assert.ok(location.endsWith('#'))
  const authorization = new URL(location)
  assert.equal(authorization.searchParams.get('redirect_uri'), callback)
  assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256')
  const flowCookie = start.headers.get('set-cookie').split(';')[0]
  const reject = await request('/login/callback?error=access_denied', { cookie: flowCookie })
  assert.equal(reject.status, 400)
  assert.equal(reject.headers.get('location'), null)
  assert.match(await reject.text(), /href="\/projects\/example\?x=1&amp;y=2"/)

  const flow = JSON.parse(decodeURIComponent(flowCookie.split('=')[1]))
  for (const destination of ['//other.example.test/', '/one/..//other.example.test/', '/\\other.example.test/']) {
    const changed = flowCookie.split('=')[0] + '=' + encodeURIComponent(JSON.stringify({ ...flow, destination }))
    const fail = await request('/login/callback', { cookie: changed })
    assert.match(await fail.text(), /href="\/"/)
  }

  const session = await tk.sessions.create({ grants: ['read:*'] }, 'test')
  const authenticated = await request('/projects/example', { cookie: cookie.name + '=' + session.secret })
  assert.equal(authenticated.status, 200)
  assert.equal(await authenticated.text(), 'app')
})
