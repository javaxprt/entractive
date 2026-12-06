import React, { useEffect, useState } from 'react'
import { loginRequest } from './authConfig'
import { getToken, callApi, callGraphMe } from './api'

// Local-dev aid (App.jsx only renders this on localhost): shows what is inside
// the ID token and the API access token, and exercises /api/me and Graph /me.
// The Graph access token is deliberately not decoded: it is meant for Graph
// alone and its format is not a contract.
const FIELDS = ['name', 'preferred_username', 'upn', 'roles', 'scp', 'aud', 'iss', 'exp']

function decodeJwt(token) {
  const b64 = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

function show(key, value) {
  if (value === undefined) return '(not in this token)'
  if (key === 'exp') return `${value} (${new Date(value * 1000).toISOString()})`
  return Array.isArray(value) ? value.join(', ') : String(value)
}

function Claims({ id, title, note, claims }) {
  return (
    <section className="card" data-testid={id}>
      <h2>{title}</h2>
      <p className="muted">{note}</p>
      <table className="claims">
        <tbody>
          {FIELDS.map((k) => (
            <tr key={k}><th scope="row">{k}</th><td data-claim={k}>{show(k, claims[k])}</td></tr>
          ))}
        </tbody>
      </table>
      <details>
        <summary>All claims</summary>
        <pre>{JSON.stringify(claims, null, 2)}</pre>
      </details>
    </section>
  )
}

export default function TokenDebug({ instance, account }) {
  const [api, setApi] = useState(null)
  const [error, setError] = useState(null)
  const [out, setOut] = useState(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    let live = true
    getToken(instance, account, loginRequest)
      .then((token) => { if (live && token) setApi({ token, claims: decodeJwt(token) }) })
      .catch((err) => { if (live) setError(err.message) })
    return () => { live = false }
  }, [instance, account])

  async function run(label, fn) {
    setOut({ label, pending: true })
    try { setOut({ label, ...(await fn()) }) } catch (err) { setOut({ label, error: err.message }) }
  }

  async function copyToken() {
    try { await navigator.clipboard.writeText(api.token); setCopied(true) } catch { setCopied(false) }
  }

  return (
    <>
      <Claims id="id-token-claims" title="ID token claims"
        note="Who signed in. For the SPA only; it is never sent to the API."
        claims={account?.idTokenClaims ?? {}} />

      {error && <section className="card"><p className="err">Could not get the API token: {error}</p></section>}
      {api && (
        <Claims id="access-token-claims" title="API access token claims"
          note="What the resource server validates: aud, iss, exp, then scp and roles."
          claims={api.claims} />
      )}

      <section className="card" data-testid="debug-calls">
        <h2>Try the token</h2>
        <div className="row">
          <button onClick={() => run('GET /api/me', () => callApi(instance, account, '/api/me'))}>Call /api/me</button>
          <button onClick={() => run('GET graph.microsoft.com/v1.0/me', () => callGraphMe(instance, account))}>Call Graph /me</button>
          <button disabled={!api} onClick={copyToken}>{copied ? 'Copied' : 'Copy API access token'}</button>
        </div>
        <p className="muted">The copied token is a live credential until its <code>exp</code>. Paste it only into Bruno's secret variable.</p>
        {out && (
          <>
            <p><strong>{out.label}</strong></p>
            {out.pending && <p className="muted">Calling…</p>}
            {out.error && <p className="err">Error: {out.error}</p>}
            {out.status !== undefined && (
              <>
                <p data-testid="debug-status">HTTP {out.status || '—'}{out.note ? ` · ${out.note}` : ''}</p>
                <pre>{typeof out.body === 'string' ? out.body : JSON.stringify(out.body, null, 2)}</pre>
              </>
            )}
          </>
        )}
      </section>
    </>
  )
}
