// Only the server sees the configuration and full route rules. Pass metadata, never a
// session handle or callback, to the rendering app.
export function renderSession(managed: boolean, version: 2 | 3): string {
  const split = version === 3;
  return `import { getRouteRules, useServerHooks } from 'nuxt/server'
${managed ? "import config from '#server/unauth.config'" : ""}
${managed && split ? "import { moveCookies } from '#unauth/session-runtime'" : ""}

export default () => {
  const hooks = useServerHooks()
  ${
    split
      ? `const pending = new WeakMap()
  hooks.hook('request', event => { if (event.context) pending.set(event.context, event.res) })`
      : ""
  }
  hooks.hook('render:route', (route, { event }) => {
    const rules = getRouteRules(event)
    ${split ? "const outer = pending.get(event.context)" : ""}
    // Middleware can write to a different response than the app renderer.
    const policies = [
      new Headers(rules.headers || {}).get('cache-control'),
      event.res.headers?.get?.('cache-control'),
      ${split ? "outer?.headers?.get('cache-control')" : "event.node?.res?.getHeader('cache-control')"},
    ]
    const defer = Boolean(rules.cache || rules.isr || rules.swr || rules.prerender ||
      (route.canStream && route.prefersStream) || policies.some(cache =>
        cache && !/\\b(?:private|no-store)\\b/i.test(cache)))
    ${managed ? "const name = config.session.name ?? '__Host-unauth'" : ""}
    event.context.unauthRender = { defer${managed ? ", name" : ""} }
    ${
      managed && split
        ? `if (outer && !defer) {
      moveCookies(outer.headers, event.res.headers, name)
      // Some builders move the normal headers themselves but leave the error copy behind.
      if (outer.errHeaders && event.res.errHeaders) moveCookies(outer.errHeaders, event.res.errHeaders, name)
    }`
        : ""
    }
  })
}
`;
}

export const cookies: string = `import { useCookie, useNuxtApp, useRequestEvent, useRequestHeader, useResponseHeader } from '#app'
import { defineUseFetchAddon } from '#app/composables/addons'
import { cookieHeader, forwardCookies, localRequest, requireLocalRequest } from '#unauth/session-runtime'

export function rendering() {
  const event = useRequestEvent()
  const render = event?.context?.unauthRender as { defer: boolean; name?: string } | undefined
  return { event, render }
}

export function noStore() {
  const event = useRequestEvent()
  if (!event) return
  useResponseHeader('cache-control').value = 'no-store'
  if ('headers' in event.res && event.res.headers instanceof Headers)
    event.res.headers.set('cache-control', 'no-store')
  if ('errHeaders' in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set('cache-control', 'no-store')
}

/** Carry managed credential changes between sequential local requests and the page response. */
export const sessionCookies = defineUseFetchAddon({
  setup(opts) {
    if (import.meta.client || opts.$fetch) return
    const { event, render } = rendering()
    const name = render?.name
    if (!event || !name || render?.defer) return
    const app = useNuxtApp()
    const incoming = useRequestHeader('cookie') || ''
    const base = app.$config.app.baseURL
    // ofetch copies options and headers on retry. Only replace cookies we supplied.
    const participating = Symbol()
    opts.onRequest.push(({ request, options }) => {
      requireLocalRequest(request, options, base)
      options.redirect = 'manual'
      if (options.headers.has('cookie') && !(participating in options)) return
      Object.assign(options, { [participating]: true })
      app.runWithContext(() => {
        noStore()
        const header = cookieHeader(incoming, name, key =>
          useCookie<string | undefined>(key, { readonly: true, decode: s => s ?? undefined }).value)
        options.headers.set('cookie', header)
      })
    })
    opts.onResponse.unshift(({ request, options, response }) => {
      if (!(participating in options) || !localRequest(request, options, base) || response.redirected) return
      forwardCookies(event.res, name, response.headers.getSetCookie())
    })
  },
})
`;

export function sessionComposable(path: string | undefined, access: boolean): string {
  return `import { computed, readonly, watch } from 'vue'
import { createError, getRouteRules, onNuxtReady, useNuxtApp, useNuxtData, useState } from '#app'
import { createUseFetch, type FetchResult } from '#app/composables/fetch'
import { publicView, suppliedView } from '#unauth/session-runtime'
import { noStore, rendering, sessionCookies } from './cookies'
${access ? "import { validateAccess } from './access'" : ""}

const path = ${JSON.stringify(path)}
const key = 'unauth:session'
const withAccess = ${access}
type Projected<T> = T extends { user: infer U } ? U : never
type User = ${path ? "Projected<FetchResult<typeof path, 'get'>>" : "unknown"}
type View = { signedIn: boolean; user?: User${access ? "; access?: unknown" : ""} }
export const useSessionRequest = createUseFetch({ addons: [sessionCookies] })

function accept(value: unknown) {
  const view = publicView(value, withAccess)
  ${access ? "validateAccess(view.access)" : ""}
  return view as View
}

/** Read the last successful public session. Only an explicit guest response means signed out. */
export function useAuthSession() {
  const app = useNuxtApp()
  const snapshot = useState<View | undefined>('unauth:view')
  // Nuxt 4 starts another initial load after an error. Retry only on explicit refresh.
  const initial = useState<'defer' | 'failed' | undefined>('unauth:initial')
  if (import.meta.server && !initial.value) {
    const { event, render } = rendering()
    const page = app.ssrContext?.url.split('?')[0] || '/'
    const rules = getRouteRules({ path: page })
    if (import.meta.prerender || !event || render?.defer || rules.payload || page === path) {
      initial.value = 'defer'
    } else {
      noStore()
      if (!snapshot.value) {
        const supplied = suppliedView(event, path, withAccess)
        if (supplied) snapshot.value = accept(supplied)
      }
    }
  }
  const defer = initial.value === 'defer'
  const immediate = !initial.value && Boolean(path || snapshot.value)
  const task = useSessionRequest(path ?? '', {
    key, retry: 0, redirect: 'manual', dedupe: 'defer', watch: false, serialize: false,
    server: !defer, immediate, enabled: Boolean(path) && !(import.meta.server && defer),
    getCachedData: (_key, _app, { cause }) => cause === 'initial' ? snapshot.value : undefined,
    onResponse({ response }) {
      if (!response.ok || response.redirected) throw createError({
        statusCode: response.status >= 400 ? response.status : 502,
        message: 'Could not load the public session.',
      })
    },
    transform: accept,
  })
  const { data } = useNuxtData<View>(key)
  watch(data, value => { if (value !== undefined) snapshot.value = value }, { flush: 'sync' })
  watch(task.status, status => {
    if (status === 'error') initial.value = 'failed'
    if (status === 'success') initial.value = undefined
  }, { flush: 'sync' })
  if (import.meta.client && defer && path) onNuxtReady(() => {
    if (task.status.value === 'idle' && !snapshot.value) {
      initial.value = undefined
      void task.refresh()
    }
  })
  const session = readonly(snapshot)
  const fields = {
    session,
    user: computed(() => session.value?.user),
    signedIn: computed(() => snapshot.value?.signedIn),
    status: computed(() => {
      if (task.status.value !== 'idle') return task.status.value
      if (task.error.value) return 'error'
      return snapshot.value ? 'success' : 'idle'
    }),
    error: readonly(task.error),
    refresh: task.refresh,
    clear() {
      task.clear()
      snapshot.value = undefined
      initial.value = undefined
    },
  }
  return Object.assign(task.then(() => fields), fields)
}
`;
}
