// Compile against the application's Vue, Nuxt and generated catalog, not the module's build host.
export const composable: string = `import { computed, shallowRef } from 'vue'
import { useNuxtApp, useState, type NuxtApp } from '#app'
import { catalog } from '#unauth/catalog'
import { accessClock, browserReader, type AccessInput } from '#unauth/access-runtime'

type Permission = typeof catalog.permissions[number]
type Source = () => AccessInput<Permission> | null | undefined
const reader = browserReader(catalog)
export function validateAccess(value: unknown) {
  if (value !== undefined) reader.select(value as AccessInput<Permission>, () => 0)
}
type Could = ReturnType<typeof reader.select>
type Checks = Pick<typeof reader, 'place' | 'isPermission'> & {
  can: (...args: Parameters<Could>) => boolean | undefined
  could: Could
}
const apps = new WeakMap<NuxtApp, ReturnType<typeof setup>>()

function setup(app: NuxtApp) {
  const view = useState<{ access?: AccessInput<Permission> } | undefined>('unauth:view')
  const renderedAt = useState<number | undefined>('unauth:at')
  const revision = shallowRef(0)
  const clock = accessClock(() => { revision.value++ })
  if (import.meta.client) {
    if (app.isHydrating) app.hooks.hookOnce('app:suspense:resolve', () => { revision.value++ })
    app.vueApp.onUnmount(clock.stop)
  }

  function now(changes: readonly number[]) {
    if (import.meta.server) return renderedAt.value ??= Date.now() / 1000
    void revision.value
    if (app.isHydrating && renderedAt.value !== undefined) return renderedAt.value
    return clock.now(changes)
  }

  function bind(source: Source): Checks {
    const check = computed(() => reader.select(source(), now))
    const could: Could = (permission, options) => check.value(permission, options)
    return { can: (...args) => could(...args)?.allowed, could, place: reader.place, isPermission: reader.isPermission }
  }

  return { bind, global: bind(() => view.value?.access) }
}

/** Read the shared view or only the supplied resource view. Neither form fetches. */
export function useAuthz(...args: [] | [source: Source]): Checks {
  const app = useNuxtApp()
  let access = apps.get(app)
  if (!access) {
    access = setup(app)
    apps.set(app, access)
  }
  return args.length ? access.bind(args[0]) : access.global
}
`;

export const plugin: string = `import { defineNuxtPlugin } from '#app'
import { useAuthz } from './access'

export default defineNuxtPlugin(() => {
  const { can, could } = useAuthz()
  return { provide: { can, could } }
})
`;
