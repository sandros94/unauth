<script setup lang="ts">
import { PEOPLE } from "#shared/people";

useHead({ title: "Acme · Cloud console", htmlAttrs: { lang: "en" } });
const route = useRoute();
const id = typeof route.query.id === "string" ? route.query.id : "";
const editingRoles = route.query.roles === "1";
const { signedIn, user, error: sessionError, clear } = await useAuthSession();
const {
  data: tree,
  error: treeError,
  refresh,
} = await useFetch("/api/console", { query: { id }, immediate: signedIn.value === true });
const panel = computed(() => tree.value?.panel);
const {
  data: roles,
  error: roleError,
  refresh: refreshRoles,
} = await useFetch("/api/roles", { immediate: editingRoles && tree.value?.canEditRoles === true });

const notice = ref("");
const failure = ref("");
const busy = ref(false);
const content = ref<string>();

async function run(action: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  failure.value = "";
  notice.value = "";
  content.value = undefined;

  try {
    await action();
  } catch (error) {
    const status =
      error && typeof error === "object" && "status" in error ? error.status : undefined;
    if (status === 401) failure.value = "Check the demo credentials or reload to sign in again.";
    else if (status === 403)
      failure.value = "Access refused. Reload to see your current permissions.";
    else if (status === 413) failure.value = "Shorten the request to 64 KiB or less.";
    else if (status === 404) failure.value = "Not found. Check the name or reload the tree.";
    else if (status === 422 || status === 400)
      failure.value =
        "Check the names and values. Use a future expiry and a valid permission or role.";
    else failure.value = "Couldn't complete the request. Reload to check the result.";
  } finally {
    busy.value = false;
  }
}

const name = ref("olivia");
const password = ref("");
function changeSession() {
  return run(async () => {
    if (signedIn.value) await $fetch("/api/_unauth/logout", { method: "POST" });
    else
      await $fetch("/api/login", {
        method: "POST",
        body: { name: name.value, password: password.value },
      });

    clear();
    tree.value = undefined;
    roles.value = undefined;
    location.replace("/");
  });
}

function reveal(object?: string) {
  return run(async () => {
    const response = await $fetch("/api/content", { query: { id, name: object } });
    content.value = response.text;
  });
}

const objectName = ref("");
const text = ref("");
const destination = ref("");
const member = ref("");
const group = ref("");
const subject = ref("");
const kind = ref("assign");
const value = ref("");
const expires = ref("");

function change(
  path: "/api/actions" | "/api/move" | "/api/members" | "/api/rules",
  body: Record<string, unknown>,
  message: string,
) {
  return run(async () => {
    await $fetch(path, { method: "POST", body: { id, ...body } });
    if (body.operation === "delete") {
      location.replace("/");
      return;
    }
    await refresh();
    destination.value = "";
    notice.value = message;
  });
}

function saveRule(remove: boolean) {
  return change(
    "/api/rules",
    {
      kind: kind.value,
      subject: subject.value,
      value: value.value,
      remove,
      expiresAt: remove || !expires.value ? undefined : Date.parse(expires.value) / 1000,
    },
    remove ? "Rule removed." : "Rule saved.",
  );
}

function deleteProject() {
  if (confirm(`Delete ${id}, its resources, data and rules? You cannot undo this.`))
    return change("/api/actions", { operation: "delete" }, "Project deleted.");
}

const roleName = ref("");
const entries = ref("");
function saveRole() {
  return run(async () => {
    await $fetch("/api/roles", {
      method: "POST",
      body: {
        name: roleName.value,
        entries: entries.value
          .split(",")
          .map((entry) => entry.trim())
          .filter(Boolean),
      },
    });
    await refreshRoles();
    notice.value = "Role saved. New checks use this definition.";
  });
}
</script>

<template>
  <a class="skip" href="#workspace">Skip to workspace</a>
  <header>
    <h1>Acme <span>Cloud console</span></h1>
    <div v-if="signedIn" class="row">
      <strong>{{ user?.name }}</strong>
      <button :disabled="busy" @click="changeSession">Sign out</button>
    </div>
  </header>
  <p v-if="sessionError || treeError || roleError" role="alert">
    Couldn't load your account or resources. <a href="/">Reload the console</a>.
  </p>
  <p v-if="failure" role="alert">{{ failure }} <a href="/">Reload</a></p>
  <div role="status">{{ busy ? "Sending request…" : notice }}</div>
  <main v-if="signedIn === false" id="workspace" class="card login">
    <h2>Sign in to the demo</h2>
    <p>
      Use <code>pw</code> for every account. Try olivia to manage roles, sam to manage access or
      erin to build and deploy.
    </p>
    <form @submit.prevent="changeSession">
      <label>
        Account
        <select v-model="name" name="name" autocomplete="username">
          <option v-for="person in PEOPLE" :key="person">{{ person }}</option>
        </select>
      </label>
      <label>
        Password
        <input
          v-model="password"
          name="password"
          type="password"
          autocomplete="current-password"
          required
        />
      </label>
      <button :disabled="busy">Sign in</button>
    </form>
  </main>
  <div v-else-if="tree && signedIn" class="layout">
    <nav aria-label="Resources" class="card">
      <div class="row">
        <h2>Resources</h2>
        <a href="/">Overview</a>
      </div>
      <a
        v-if="tree.canEditRoles"
        href="/?roles=1"
        :aria-current="editingRoles ? 'page' : undefined"
      >
        Custom roles
      </a>
      <p v-if="!tree.nodes.length">No visible resources. Ask an access manager to share one.</p>
      <ul>
        <li v-for="node in tree.nodes" :key="node.id" :style="{ paddingLeft: `${node.depth}em` }">
          <a :href="`/?id=${node.id}`" :aria-current="node.id === id ? 'page' : undefined">
            {{ node.id }} <small>{{ node.kind }}</small>
          </a>
        </li>
      </ul>
    </nav>
    <main id="workspace">
      <section v-if="editingRoles && tree.canEditRoles" class="card">
        <h2>Custom roles</h2>
        <p>
          Changes apply everywhere, including in denies. Choose a role to edit it or enter a new
          name.
        </p>
        <p v-for="role in roles" :key="role.name">
          <button
            :disabled="busy"
            @click="
              roleName = role.name;
              entries = role.entries.join(', ');
            "
          >
            {{ role.name }}
          </button>
          {{ role.entries.join(", ") || "No permissions" }}
        </p>
        <form @submit.prevent="saveRole">
          <label>
            Role name
            <input v-model.trim="roleName" name="role" required maxlength="64" />
          </label>
          <label>
            Entries, separated by commas
            <textarea v-model="entries" name="entries" placeholder="deployer, bucket:write" />
          </label>
          <button :disabled="busy">Save role</button>
        </form>
      </section>
      <template v-else-if="panel">
        <section class="card">
          <small>{{ panel.kind }}</small>
          <h2>{{ panel.id }}</h2>
          <template v-if="panel.kind === 'bucket'">
            <h3>Objects</h3>
            <p v-if="panel.deletePreview !== null">
              Catalog preview: bucket deletion would be
              {{ panel.deletePreview ? "allowed" : "denied" }}.
            </p>
            <p v-if="panel.objects.length === 32">
              Showing the first 32 names. Open other objects by name.
            </p>
            <p v-if="!panel.canList">You can't list objects in this bucket.</p>
            <p v-else-if="!panel.objects.length">This bucket is empty.</p>
            <ul v-else>
              <li v-for="object in panel.objects" :key="object.name" class="row">
                <button v-if="panel.canOpen" :disabled="busy" @click="reveal(object.name)">
                  {{ object.name }}
                </button>
                <span v-else>{{ object.name }}</span>
                <small>{{ object.bytes }} bytes</small>
              </li>
            </ul>
            <form
              v-if="panel.canUpload || panel.canOpen"
              @submit.prevent="
                panel?.canUpload
                  ? change(
                      '/api/actions',
                      { operation: 'upload', name: objectName, text },
                      'Object saved.',
                    )
                  : reveal(objectName)
              "
            >
              <label>
                Object name
                <input v-model="objectName" name="name" required maxlength="200" />
              </label>
              <template v-if="panel.canUpload">
                <label>
                  Contents
                  <textarea v-model="text" name="text" required maxlength="20000" />
                </label>
                <small>Saving replaces any object with the same name.</small>
                <button :disabled="busy">Save object</button>
              </template>
              <button
                v-if="panel.canOpen"
                type="button"
                :disabled="busy || !objectName"
                @click="reveal(objectName)"
              >
                Open by name
              </button>
            </form>
          </template>
          <template v-else-if="panel.kind === 'secret'">
            <button v-if="panel.canReveal" :disabled="busy" @click="reveal()">Reveal secret</button>
            <p v-else>You can't read this secret.</p>
          </template>
          <template v-else-if="panel.kind === 'project' || panel.kind === 'service'">
            <button
              v-if="panel.canBuild"
              :disabled="busy"
              @click="change('/api/actions', { operation: 'build' }, 'Build recorded.')"
            >
              Run build
            </button>
            <button
              v-if="panel.canDeploy"
              :disabled="busy"
              @click="change('/api/actions', { operation: 'deploy' }, 'Deployment recorded.')"
            >
              Deploy
            </button>
            <h3>Recent operations</h3>
            <p v-if="!panel.history.length">No operations recorded yet.</p>
            <ul>
              <li v-for="item in panel.history" :key="item.id">
                #{{ item.id }} · {{ item.operation }} by {{ item.actor }} ·
                {{ new Date(item.at).toISOString() }}
              </li>
            </ul>
          </template>
          <p v-else>Select a resource in the tree to see its operations.</p>
          <div v-if="content !== undefined">
            <pre>{{ content }}</pre>
            <button @click="content = undefined">Hide contents</button>
          </div>
        </section>
        <section v-if="panel.destinations.length" class="card">
          <h3>Move {{ id }}</h3>
          <p>This changes inherited access for the entire subtree.</p>
          <form @submit.prevent="change('/api/move', { to: destination }, 'Resource moved.')">
            <label>
              Destination
              <select v-model="destination" name="destination" required>
                <option disabled value="">Choose a parent</option>
                <option v-for="target in panel.destinations" :key="target">{{ target }}</option>
              </select>
            </label>
            <button :disabled="busy">Move resource</button>
          </form>
        </section>
        <section v-if="panel.canManage" class="card">
          <h3>Access on {{ id }} and its descendants</h3>
          <p>
            Enter the same subject, kind and value to remove a rule. You can't change your own rules
            or those of your groups.
          </p>
          <form @submit.prevent="saveRule(false)">
            <label>
              Subject
              <input
                v-model.trim="subject"
                name="subject"
                placeholder="user:gina or group:web-team"
                maxlength="64"
                required
              />
            </label>
            <label>
              Kind
              <select v-model="kind" name="kind">
                <option>assign</option>
                <option>deny</option>
                <option>exclude</option>
              </select>
            </label>
            <label>
              Permission, wildcard or role
              <input
                v-model.trim="value"
                name="value"
                placeholder="secret:access, bucket:* or viewer"
                required
                maxlength="64"
              />
            </label>
            <label>
              Expires at (optional, local time)
              <input v-model="expires" name="expires" type="datetime-local" step="1" />
            </label>
            <div class="row">
              <button :disabled="busy">Save rule</button>
              <button type="button" :disabled="busy" @click="saveRule(true)">Remove rule</button>
            </div>
          </form>
        </section>
        <section v-if="panel.groups.length" class="card">
          <h3>Groups</h3>
          <p v-for="team in panel.groups" :key="team.id">
            <strong>{{ team.id }}</strong> {{ team.members.join(", ") || "No members" }}
          </p>
          <form
            @submit.prevent="
              change('/api/members', { group, member, remove: false }, 'Member added.')
            "
          >
            <label>
              Group
              <select v-model="group" name="group" required>
                <option disabled value="">Choose a group</option>
                <option v-for="team in panel.groups" :key="team.id">{{ team.id }}</option>
              </select>
            </label>
            <label>
              Member
              <select v-model="member" name="member" required>
                <option disabled value="">Choose a person</option>
                <option v-for="person in PEOPLE" :key="person" :disabled="person === user?.name">
                  {{ person }}
                </option>
              </select>
            </label>
            <div class="row">
              <button :disabled="busy">Add member</button>
              <button
                type="button"
                :disabled="busy || !member || !group"
                @click="change('/api/members', { group, member, remove: true }, 'Member removed.')"
              >
                Remove member
              </button>
            </div>
          </form>
        </section>
        <section v-if="panel.canDelete" class="card">
          <button class="danger" :disabled="busy" @click="deleteProject">Delete project</button>
        </section>
      </template>
      <section v-else class="card">
        <h2>{{ id || editingRoles ? "Not available" : "Explore Acme" }}</h2>
        <p>
          Select a resource to see its current controls. Reload to pick up changes made in another
          session.
        </p>
      </section>
    </main>
  </div>
</template>

<style>
:root {
  font:
    100%/1.5 system-ui,
    sans-serif;
  background: #edf3f6;
  color: #152e43;
}
* {
  box-sizing: border-box;
}
body {
  max-width: 72rem;
  margin: auto;
  padding: 1rem;
  overflow-wrap: anywhere;
}
header,
.row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  flex-wrap: wrap;
}
h1,
h2,
h3 {
  margin: 0 0 0.4rem;
  line-height: 1.3;
}
h1 span,
small {
  font-size: 0.875rem;
  color: #436077;
  font-weight: 500;
}
a {
  color: #115a79;
  text-underline-offset: 0.2em;
}
.skip:not(:focus) {
  position: absolute;
  left: -9999px;
}
.layout {
  display: grid;
  grid-template-columns: minmax(18rem, 1fr) 2fr;
  gap: 1rem;
  align-items: start;
}
.card {
  background: white;
  border: 1px solid #c9dbe3;
  border-radius: 0.9rem;
  padding: 1.25rem;
  margin-bottom: 1rem;
  min-width: 0;
}
main {
  min-width: 0;
}
.login {
  max-width: 28rem;
  margin: 5vh auto;
}
ul {
  padding: 0;
  list-style: none;
}
li {
  margin: 0.35rem 0;
}
nav a {
  display: flex;
  justify-content: space-between;
  gap: 0.25rem;
  padding: 0.3rem;
  border-radius: 0.25rem;
}
nav a:hover,
nav [aria-current] {
  background: #def1f7;
}
form,
label {
  display: grid;
  gap: 0.4rem;
  min-width: 0;
}
form {
  gap: 0.9rem;
}
button,
input,
textarea,
select {
  font: inherit;
  max-width: 100%;
  min-width: 0;
  color: inherit;
  background: white;
  border: 1px solid #829fad;
  padding: 0.5rem 0.75rem;
  border-radius: 0.4rem;
}
textarea {
  min-height: 6rem;
  resize: vertical;
}
button {
  cursor: pointer;
  justify-self: start;
  background: #15546d;
  border-color: transparent;
  color: white;
  font-weight: 600;
}
button:hover {
  background: #102e41;
}
button:disabled {
  opacity: 0.65;
  cursor: default;
}
button.danger {
  background: #96341c;
}
:focus-visible {
  outline: 3px solid #bd5200;
  outline-offset: 3px;
}
pre {
  white-space: pre-wrap;
  background: #edf3f6;
  padding: 0.8rem;
}
[role="status"] {
  min-height: 1.75rem;
  color: #115c53;
}
[role="alert"] {
  color: #862c15;
}
@media (max-width: 48rem) {
  .layout {
    grid-template-columns: minmax(0, 1fr);
  }
  nav ul {
    max-height: 14rem;
    overflow: auto;
  }
}
</style>
