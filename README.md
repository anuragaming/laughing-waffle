# K12Online proxy

Proxy K12Online through the Vercel deployment so the browser stays on
`https://bypass-k12.vercel.app` after login.

## Use a school-specific host

K12Online hosts each school on its own subdomain, for example
`quangngai.k12online.vn`. Put the school label after `/_t/`:

```text
https://bypass-k12.vercel.app/_t/quangngai/51000705/page/home?&site=2003014
```

The first request only sets the active school and redirects to the same
path without `/_t/...`, so the address bar never leaves the proxy:

```text
https://bypass-k12.vercel.app/51000705/page/home?&site=2003014
```

You can also append `&__tenant=quangngai` to any deep link. Use
`/_t/default/...` or `__tenant=default` to return to the shared
`k12online.vn` host.

## Multiple accounts

Each school subdomain has its own proxied cookie set, so signing into
another school does not overwrite the previous school's session. The
active school is stored in the `__k12_upstream` cookie and is shared by
all tabs in the same browser profile. Open that school's `/_t/...` link
to switch back to it.

## Notes

- Static assets on `static.k12online.vn`, `cdn`, `chat` and `oss` still
  load directly from the original CDN so they are not slowed down by the
  proxy.
- Absolute URLs in HTML, JSON and JavaScript are rewritten to the proxy
  host. Redirects (`Location`) to another school subdomain also update
  the active-school cookie.

## Stale cookies

Cookies left by older deployments are removed automatically. If a
browser still gets a login loop, open this once to clear every proxy
and legacy K12 cookie, then sign in again:

```text
https://bypass-k12.vercel.app/__reset
```

## Health

```text
https://bypass-k12.vercel.app/health
```
