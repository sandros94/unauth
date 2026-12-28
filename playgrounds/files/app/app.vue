<script setup lang="ts">
import { ADMIN, ROLES, SHARES } from "#shared/catalog";

useHead({ title: "Files · Acme", htmlAttrs: { lang: "en" } });
const session = await useAuthSession();
const shared = useAuthz();
const login = async () =>
  $fetch("/api/login", {
    method: "POST",
    body: { name: username.value, password: password.value },
    retry: 0,
  });
const signedIn = shallowRef<Awaited<ReturnType<typeof login>>>();
const local = useAuthz(() => signedIn.value?.access);
const account = computed(() => (signedIn.value ? local : shared));
const user = computed(() => (signedIn.value?.signedIn ? signedIn.value.user : session.user.value));
const username = ref("");
const password = ref("");
const busy = ref(false);
const message = ref("");
const failure = ref("");
const billing = useCheckedFetch("/api/billing", {
  immediate: false,
  watch: false,
  retry: 0,
  access: () => account.value.can("billing:read", { place: ADMIN }),
});
const { data: invoice } = billing;

const readProfile = () => $fetch("/api/profile", { retry: 0 });
const readPeople = (page: number) => $fetch("/api/people", { query: { page }, retry: 0 });
const readContent = (id: string, page: number, mode: string) =>
  $fetch("/api/content", { query: { id, page, mode }, retry: 0 });
const profile = shallowRef<Awaited<ReturnType<typeof readProfile>>>();
const directory = shallowRef<Awaited<ReturnType<typeof readPeople>>>();
const item = shallowRef<Awaited<ReturnType<typeof readContent>>>();
const { can } = useAuthz(() => item.value?.access);
const target = computed(() => ({ place: item.value?.place }));
const content = ref("");
const comment = ref("");
const newName = ref("");
const kind = ref("file");
const recipient = ref("");
const role = ref("viewer");
const seconds = ref("");
const jump = ref("");

function clearPage() {
  billing.clear();
  directory.value = undefined;
  profile.value = undefined;
  item.value = undefined;
  content.value = comment.value = newName.value = recipient.value = seconds.value = jump.value = "";
  role.value = "viewer";
  kind.value = "file";
}

async function run(action: () => Promise<void>, savingFile = false) {
  if (busy.value) return;
  if (
    !savingFile &&
    item.value?.kind === "file" &&
    content.value !== item.value.content &&
    !window.confirm("Discard your unsaved edits?")
  )
    return;
  busy.value = true;
  failure.value = message.value = "";
  try {
    await action();
  } catch (error) {
    const status = (error as { statusCode?: number }).statusCode;
    if (status === 401) {
      clearPage();
      signedIn.value = undefined;
      session.clear();
      failure.value = "Sign in again. Check your name and password.";
    } else if (status === 403 || status === 404) {
      clearPage();
      failure.value = "You don’t have access. Check the ID or ask a manager.";
    } else if (status === 409)
      failure.value = "No change saved. Reopen this section and check the current values.";
    else if (status === 400)
      failure.value = "Check the name, sharing details or destination and try again.";
    else
      failure.value = "Couldn’t confirm the result. Check the current values before trying again.";
  } finally {
    busy.value = false;
  }
}

function signIn() {
  void run(async () => {
    const result = await login();
    clearPage();
    session.clear();
    signedIn.value = result;
    password.value = "";
  });
}

function signOut() {
  void run(async () => {
    await $fetch("/api/_unauth/logout", { method: "POST", retry: 0 });
    clearPage();
    session.clear();
    signedIn.value = undefined;
    username.value = "";
  });
}

function show(section: "profile" | "people" | "billing", page = 0) {
  void run(async () => {
    clearPage();
    if (section === "people") directory.value = await readPeople(page);
    else if (section === "profile") profile.value = await readProfile();
    else {
      await billing.execute();
      if (billing.error.value) throw billing.error.value;
    }
  });
}

function openItem(id: string, page = 0, mode = "open") {
  void run(async () => {
    clearPage();
    item.value = await readContent(id, page, mode);
    content.value = item.value.content ?? "";
  });
}

function change(action: string, fields: Record<string, unknown>) {
  const id = item.value?.id;
  if (!id) return;
  if (
    action === "unshare" &&
    !window.confirm("Remove this direct share? Other shares still apply.")
  )
    return;
  void run(async () => {
    const result = await $fetch("/api/change", {
      method: "POST",
      body: { action, id, ...fields },
      retry: 0,
    });
    clearPage();
    jump.value = result.id;
    message.value = "Saved. Reopen the item to see changes. Reads can lag by up to 5 seconds.";
  }, action === "save");
}

function admin(action: string, name: string, details?: { team?: string; role?: string }) {
  if (
    (action === "leave" || action === "revoke") &&
    !window.confirm(`Remove this access from ${name}? You can grant it again.`)
  )
    return;
  void run(async () => {
    const result = await $fetch("/api/admin", {
      method: "POST",
      body: { action, name, ...details },
      retry: 0,
    });
    clearPage();
    if (action === "drive") jump.value = result.id;
    message.value =
      action === "drive"
        ? "Drive created. Open it by ID below."
        : "Saved. Open People to check the updated membership.";
  });
}
</script>

<template>
  <main>
    <header>
      <span>Acme / Workspace</span>
      <h1>Shared drives</h1>
    </header>
    <p role="status">{{ busy ? "Working…" : message }}</p>
    <p v-if="failure" role="alert">{{ failure }}</p>
    <fieldset :disabled="busy">
      <template v-if="user">
        <nav>
          <strong>{{ user.name }}</strong>
          <button @click="show('profile')">Profile</button>
          <button @click="openItem('home')">Drives and shared items</button>
          <button v-if="account.can('member:manage', { place: ADMIN })" @click="show('people')">
            People
          </button>
          <button v-if="account.can('billing:read', { place: ADMIN })" @click="show('billing')">
            Billing
          </button>
          <button @click="signOut">Sign out</button>
        </nav>
        <form @submit.prevent="openItem(jump)">
          <label
            >Item ID
            <input v-model="jump" name="id" placeholder="plans" required maxlength="36" /></label
          ><button>Open by ID</button>
        </form>
        <section v-if="profile">
          <h2>{{ profile.name }}</h2>
          <p>{{ profile.member ? "Acme member" : "Guest" }} · {{ profile.source }}</p>
          <p v-if="account.can('profile:read')">Your session covers this profile.</p>
        </section>
        <section v-else-if="invoice">
          <h2>Billing · {{ invoice.organisation }}</h2>
          <p>{{ invoice.plan }} · {{ invoice.invoice }} · {{ invoice.total }}</p>
        </section>
        <section v-else-if="directory">
          <h2>People</h2>
          <p>Manage direct roles and team membership. Finance also grants billing access.</p>
          <article v-for="person in directory.people" :key="person.name">
            <h3>{{ person.name }}</h3>
            <p>
              Direct roles: {{ person.roles.join(", ") || "None" }}. Teams:
              {{ person.teams.join(", ") || "None" }}.
            </p>
            <div v-if="person.name !== user.name" class="row">
              <button
                v-for="r in ROLES"
                :key="r"
                @click="
                  admin(person.roles.includes(r) ? 'revoke' : 'grant', person.name, { role: r })
                "
              >
                {{ person.roles.includes(r) ? "Revoke" : "Grant" }} {{ r }}
              </button>
              <button
                v-for="team in directory.teams"
                :key="team"
                @click="
                  admin(person.teams.includes(team) ? 'leave' : 'join', person.name, { team })
                "
              >
                {{ person.teams.includes(team) ? "Remove from" : "Add to" }} {{ team }}
              </button>
            </div>
          </article>
          <button v-if="directory.page" @click="show('people', directory.page - 1)">
            Previous people
          </button>
          <button v-if="directory.people.length === 20" @click="show('people', directory.page + 1)">
            Next people
          </button>
        </section>
        <section v-else-if="item">
          <small>{{ item.kind || "Workspace" }} · {{ item.source }} · {{ item.id }}</small>
          <h2>{{ item.name }}</h2>
          <template v-if="item.mode === 'move'">
            <h3>Move to</h3>
            <button
              v-for="dest in item.items"
              :key="dest.id"
              @click="change('move', { to: dest.id })"
            >
              {{ dest.name }} ({{ dest.id }})
            </button>
            <p v-if="!item.items.length">No writable destinations on this page.</p>
          </template>
          <template v-else>
            <template v-if="item.kind !== 'file'">
              <p v-if="!item.items.length">No visible items on this page.</p>
              <ul>
                <li v-for="child in item.items" :key="child.id">
                  <button @click="openItem(child.id)">{{ child.name }}</button> {{ child.kind }} ·
                  {{ child.id }}
                </li>
              </ul>
              <form
                v-if="item.id === 'home' && account.can('drive:create', { place: ADMIN })"
                @submit.prevent="admin('drive', newName)"
              >
                <label
                  >Drive name
                  <input v-model="newName" name="drive" required maxlength="80" /></label
                ><button>Create drive</button>
              </form>
              <form
                v-if="item.kind && can('file:write', target)"
                @submit.prevent="change(kind, { name: newName })"
              >
                <label
                  >Create
                  <select v-model="kind" name="kind">
                    <option value="file">File</option>
                    <option v-if="can('folder:create', target)" value="folder">Folder</option>
                  </select></label
                >
                <label>Name <input v-model="newName" name="name" required maxlength="80" /></label
                ><button>Create item</button>
              </form>
            </template>
            <template v-else>
              <form
                v-if="can('file:write', target)"
                @submit.prevent="change('save', { text: content })"
              >
                <label
                  >File contents<textarea
                    v-model="content"
                    name="content"
                    rows="6"
                    maxlength="4000"
                  /></label
                ><button>Save file</button>
              </form>
              <pre v-else>{{ item.content }}</pre>
              <h3>Recent comments</h3>
              <p v-if="!item.comments.length">No comments yet.</p>
              <p v-for="(entry, i) in item.comments" :key="i">
                <strong>{{ entry.author }}</strong> {{ entry.text }}
              </p>
              <form
                v-if="can('file:comment', target)"
                @submit.prevent="change('comment', { text: comment })"
              >
                <label
                  >Comment
                  <input v-model="comment" required name="comment" maxlength="500" /></label
                ><button>Post comment</button>
              </form>
            </template>
            <button
              v-if="item.kind && item.kind !== 'drive' && can('file:write', target)"
              @click="openItem(item.id, 0, 'move')"
            >
              Choose move destination
            </button>
            <details v-if="can('file:share', target)">
              <summary>Manage sharing</summary>
              <form
                @submit.prevent="
                  change('share', {
                    subject: recipient,
                    role,
                    endsIn: seconds ? Number(seconds) : undefined,
                  })
                "
              >
                <label
                  >Person or team
                  <input
                    v-model="recipient"
                    name="subject"
                    required
                    placeholder="user:erin or team:design"
                /></label>
                <label
                  >Role
                  <select v-model="role" name="role">
                    <option
                      v-for="r in SHARES"
                      :key="r"
                      :disabled="r === 'manager' && !can('drive:manage', target)"
                    >
                      {{ r }}
                    </option>
                  </select></label
                >
                <label
                  >Seconds (optional)
                  <input v-model="seconds" name="seconds" type="number" min="1" max="31536000"
                /></label>
                <button>Share</button
                ><button type="button" @click="change('unshare', { subject: recipient, role })">
                  Remove share
                </button>
              </form>
            </details>
          </template>
          <button v-if="item.page" @click="openItem(item.id, item.page - 1, item.mode)">
            Previous items
          </button>
          <button v-if="item.more" @click="openItem(item.id, item.page + 1, item.mode)">
            Next items
          </button>
        </section>
      </template>
      <template v-else-if="session.error.value"
        ><p>Couldn’t check your session.</p>
        <button @click="session.refresh()">Retry session check</button></template
      >
      <form v-else @submit.prevent="signIn">
        <label
          >Name <input v-model="username" name="name" required autocomplete="username"
        /></label>
        <label
          >Password
          <input
            v-model="password"
            name="password"
            type="password"
            required
            autocomplete="current-password"
        /></label>
        <button>Sign in</button>
      </form>
    </fieldset>
  </main>
</template>

<style>
body {
  font:
    1rem/1.5 system-ui,
    sans-serif;
  background: #f2f4f2;
  color: #18291e;
  margin: 0;
}
main {
  max-width: 56rem;
  margin: 3rem auto;
  padding: 0 1rem;
  overflow-wrap: anywhere;
}
header span,
small {
  font-weight: 600;
  color: #395b47;
}
h1 {
  font-size: clamp(2rem, 6vw, 3rem);
  margin: 0.2em 0;
}
fieldset {
  border: 0;
  min-width: 0;
  padding: 0;
  margin: 0;
}
nav,
section,
form,
article {
  padding: 1rem;
  border-radius: 0.7rem;
  background: white;
  margin: 1rem 0;
}
article,
section form {
  background: #f2f4f2;
}
nav,
form,
.row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: end;
}
nav strong {
  margin-right: auto;
  align-self: center;
}
button,
input,
textarea,
select {
  box-sizing: border-box;
  font: inherit;
  border: 1px solid #6b8171;
  border-radius: 0.4rem;
  padding: 0.45rem 0.7rem;
  max-width: 100%;
}
label {
  flex: 1;
  min-width: min(100%, 12rem);
}
input,
textarea,
select {
  display: block;
  width: 100%;
}
button {
  background: #15523d;
  color: white;
  cursor: pointer;
}
button:hover {
  background: #103326;
}
button:disabled {
  opacity: 0.6;
  cursor: wait;
}
summary {
  cursor: pointer;
  font-weight: bold;
  margin: 1rem 0;
}
li {
  margin: 0.5rem;
}
pre {
  white-space: pre-wrap;
}
[role="alert"] {
  color: #8e1c14;
}
:focus-visible {
  outline: 3px solid #a34a00;
  outline-offset: 3px;
}
</style>
