import type { IncomingMessage, ServerResponse } from 'node:http'
import * as oidc from 'openid-client'
import { authenticateRequest, clearSessionCookie, readCookie, sessionCookie, type CookieOptions } from './http.js'
import type { Principal, Turnkey } from './turnkey.js'

export interface OidcLoginOptions {
  issuer: string
  clientId: string
  clientSecret: string
  /** Only this issuer subject can start an app session. */
  subject: string
  /** The full registered HTTPS callback URL. Never inferred from request headers. */
  callback: string
  cookie: CookieOptions
  grants: string[]
  /** Optional restriction on existing browser sessions, such as a session label or grants. */
  acceptsSession?: (principal: Principal) => boolean
}

interface LoginFlow {
  state: string
  nonce: string
  verifier: string
  destination: string
  expires: number
}

type Handler = (req: IncomingMessage, res: ServerResponse) => Promise<boolean>
const flowCookie = { name: '__Host-turnkey_oidc' }
const flowLifetime = 5 * 60 * 1000

function httpsUrl(raw: string): URL {
  const url = new URL(raw)
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error('OIDC needs an HTTPS issuer and callback without credentials, query or fragment')
  }
  return url
}

function localDestination(raw: string | undefined, origin: string): string {
  if (!raw?.startsWith('/') || raw.startsWith('//') || raw.length > 1500 || /[\\#\x00-\x20\x7f]/.test(raw)) return '/'
  const url = new URL(raw, origin)
  if (url.origin !== origin || url.pathname.startsWith('//')) return '/'
  const destination = url.pathname + url.search
  return encodeURIComponent(destination).length <= 2000 ? destination : '/'
}

function readFlow(raw: string | undefined): LoginFlow | undefined {
  if (!raw || raw.length > 3000) return
  try {
    const flow = JSON.parse(raw) as Partial<LoginFlow> | null
    if (flow && typeof flow.state === 'string' && typeof flow.nonce === 'string' &&
        typeof flow.verifier === 'string' && typeof flow.destination === 'string' &&
        typeof flow.expires === 'number' && Number.isFinite(flow.expires) && flow.expires > Date.now()) {
      return flow as LoginFlow
    }
  } catch {
    // A malformed flow cookie is handled as an expired login.
  }
}

function middleware(handle: Handler) {
  return (req: IncomingMessage, res: ServerResponse, next: (error?: unknown) => void): void => {
    void handle(req, res).then(handled => { if (!handled) next() }, next)
  }
}

function redirect(res: ServerResponse, location: string): void {
  res.writeHead(303, { location, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' }).end()
}

function retry(res: ServerResponse, destination: string, status: number): void {
  const href = destination.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  }).end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sign-in interrupted</title><h1>Sign-in interrupted</h1><p><a href="${href}">Try signing in again</a></p></html>`)
}

/** Mount the callback at the app root and protect only routes that serve browser documents. */
export function createOidcLogin(tk: Turnkey, options: OidcLoginOptions) {
  const issuer = httpsUrl(options.issuer)
  const callbackUrl = httpsUrl(options.callback)
  const { origin } = callbackUrl
  const destinationOf = (raw: string | undefined) => {
    const destination = localDestination(raw, origin)
    return destination.split('?')[0] === callbackUrl.pathname ? '/' : destination
  }
  let configuration: Promise<oidc.Configuration> | undefined
  const client = () => configuration ??= oidc.discovery(
    issuer, options.clientId, { redirect_uris: [callbackUrl.href], id_token_signed_response_alg: 'RS256' },
    oidc.ClientSecretBasic(options.clientSecret),
    { timeout: 5, execute: [oidc.enableNonRepudiationChecks] },
  ).catch(error => {
    configuration = undefined
    throw error
  })

  const callback: Handler = async (req, res) => {
    if (req.method !== 'GET' || req.url?.split('?')[0] !== callbackUrl.pathname) return false
    const flow = readFlow(readCookie(req.headers.cookie, flowCookie.name))
    const destination = destinationOf(flow?.destination)
    res.appendHeader('Set-Cookie', clearSessionCookie(flowCookie))
    const response = new URL(callbackUrl)
    response.search = req.url.slice(callbackUrl.pathname.length)
    const states = response.searchParams.getAll('state')
    if (flow && states.length === 1 && states[0] === flow.state) {
      try {
        const tokens = await oidc.authorizationCodeGrant(await client(), response, {
          expectedState: flow.state, expectedNonce: flow.nonce, pkceCodeVerifier: flow.verifier, idTokenExpected: true,
        })
        if (tokens.claims()?.sub === options.subject) {
          const { token, secret } = await tk.sessions.create({ grants: options.grants }, 'oidc-login')
          res.appendHeader('Set-Cookie', sessionCookie(secret, token.expiresAt, options.cookie))
          redirect(res, destination)
          return true
        }
      } catch {
        // Failed or canceled callbacks require a fresh login initiated by the visitor.
      }
    }
    retry(res, destination, 400)
    return true
  }

  const protect: Handler = async (req, res) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return false
    const auth = await authenticateRequest(tk, { cookie: req.headers.cookie }, { cookie: options.cookie })
    res.setHeader('Cache-Control', 'no-store')
    if (auth.principal && auth.principal.slideSeconds !== null && (options.acceptsSession?.(auth.principal) ?? true)) {
      if (auth.setCookie) res.appendHeader('Set-Cookie', auth.setCookie)
      return false
    }
    const flow: LoginFlow = {
      state: oidc.randomState(), nonce: oidc.randomNonce(), verifier: oidc.randomPKCECodeVerifier(),
      destination: destinationOf(req.url), expires: Date.now() + flowLifetime,
    }
    try {
      const authorization = oidc.buildAuthorizationUrl(await client(), {
        redirect_uri: callbackUrl.href, scope: 'openid', state: flow.state, nonce: flow.nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(flow.verifier), code_challenge_method: 'S256',
      })
      res.appendHeader('Set-Cookie', sessionCookie(JSON.stringify(flow), new Date(flow.expires), flowCookie))
      // An explicit empty fragment stops old hash routes from following the cross-origin redirect.
      authorization.hash = '#'
      redirect(res, authorization.href)
    } catch {
      retry(res, flow.destination, 503)
    }
    return true
  }

  return { callback, protect, express: { callback: middleware(callback), protect: middleware(protect) } }
}
