export const sessionFetch: string = `import { createError, defineNuxtPlugin, useRequestFetch, useRequestHeader } from '#app'
import type { AnyServerRouteMethod, TypedFetchOptions, TypedServerResponse } from '#app'
import { forwardCookies, sessionFetchHeaders } from '#unauth/session-runtime'
import { managedCookieHeader, noStore, rendering } from './cookies'
import { beginSessionUpdate, deferSession, type SessionResponse } from './session'

// A handler may also return a raw Response. Only validated public sessions resolve.
type Result<R, M extends AnyServerRouteMethod> = SessionResponse<
  Extract<TypedServerResponse<R, unknown, M>, { signedIn: boolean }>
>
type Options<R, M extends AnyServerRouteMethod> = Pick<TypedFetchOptions<R, M>,
  'body' | 'query' | 'headers' | 'signal' | 'onResponse' | 'onResponseError'>

export default defineNuxtPlugin(app => {
  const request = useRequestFetch()
  const { event, render } = rendering()
  const incoming = import.meta.server ? useRequestHeader('cookie') || '' : ''
  const base = app.$config.app.baseURL

  /** Replace the shared public session from a trusted local response, without a second request. */
  async function sessionFetch<const R extends string, const M extends AnyServerRouteMethod = 'GET'>(
    route: R & ([Result<NoInfer<R>, NoInfer<M>>] extends [never] ? never : unknown),
    options?: Options<NoInfer<R>, NoInfer<M>> & { method?: M },
  ): Promise<Result<R, M>> {
    const publish = beginSessionUpdate(app)
    const headers = await app.runWithContext(() => {
      const deferred = import.meta.server && deferSession()
      const outgoing = sessionFetchHeaders(route, base, options?.headers as HeadersInit, deferred)
      if (import.meta.server) {
        noStore()
        if (render?.name) outgoing.set('cookie', managedCookieHeader(incoming, render.name))
      }
      return outgoing
    })
    const response = await request.raw<unknown>(String(route), {
      method: options?.method, body: options?.body, query: options?.query, headers, signal: options?.signal,
      redirect: 'manual', retry: 0, credentials: 'same-origin',
      async onResponse(context) {
        if (import.meta.server && event && render?.name && !context.response.redirected)
          forwardCookies(event.res, render.name, context.response.headers.getSetCookie())
        const hooks = options?.onResponse
        if (hooks) for (const hook of Array.isArray(hooks) ? hooks : [hooks]) await hook(context)
      },
      onResponseError: options?.onResponseError,
    })
    if (!response.ok || response.redirected) throw createError({
      statusCode: 502, message: 'Return the public session directly instead of redirecting.',
    })
    await app.runWithContext(() => publish(response._data))
    return response._data as Result<R, M>
  }
  return { provide: { sessionFetch } }
})
`;
