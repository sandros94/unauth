<script setup lang="ts">
defineProps<{ userId: string }>();

const text = ref("");
const id = ref("");
const reviewer = ref("");
const preview = ref<Awaited<ReturnType<typeof loadDraft>>>();
const busy = ref(false);
const notice = ref("");

function loadDraft() {
  return $fetch(`/api/drafts/${id.value}`, { retry: false });
}

function clearPreview() {
  preview.value = undefined;
  reviewer.value = "";
  notice.value = "";
}

async function createDraft() {
  busy.value = true;
  notice.value = "Creating draft…";
  try {
    const draft = await $fetch("/api/drafts", { method: "POST", body: { text: text.value } });
    clearPreview();
    text.value = "";
    id.value = draft.id;
    notice.value = "Draft created. Save the draft ID, then open the draft to share it.";
  } catch {
    notice.value = "Couldn't create the draft. Check your text and sign-in, then try again.";
  } finally {
    busy.value = false;
  }
}

async function openDraft() {
  clearPreview();
  busy.value = true;
  notice.value = "Opening draft…";
  try {
    preview.value = await loadDraft();
    notice.value = preview.value.canShare ? "You can share this draft." : "Read only.";
  } catch {
    notice.value = "Draft unavailable. Check the ID and ask the author for access.";
  } finally {
    busy.value = false;
  }
}

async function shareDraft(recipient: string | null) {
  busy.value = true;
  notice.value = "Updating access…";
  try {
    const result = await $fetch(`/api/drafts/${id.value}/reviewer`, {
      method: "PUT",
      body: { reviewer: recipient },
    });
    notice.value = result.shared ? "Draft shared." : "Sharing stopped.";
    if (!result.shared) reviewer.value = "";
  } catch {
    notice.value = "Couldn't update access. Check the reviewer ID and reopen the draft.";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section>
    <h2>Draft review</h2>
    <p>
      Your reviewer ID: <code id="reviewer-id">{{ userId }}</code>
    </p>
    <p>Each draft starts private. Keep its ID to open it again.</p>
    <form @submit.prevent="createDraft">
      <label>
        Draft text
        <textarea v-model="text" name="text" maxlength="2000" required :disabled="busy" />
      </label>
      <button :disabled="busy">Create draft</button>
    </form>
    <form @submit.prevent="openDraft">
      <label>
        Draft ID
        <input
          v-model.trim="id"
          name="draft"
          pattern="[0-9a-f\-]{36}"
          autocomplete="off"
          required
          :disabled="busy"
          @input="clearPreview"
        />
      </label>
      <button :disabled="busy">Open draft</button>
    </form>
    <p role="status">{{ notice }}</p>
    <blockquote v-if="preview">{{ preview.text }}</blockquote>
    <form v-if="preview?.canShare" @submit.prevent="shareDraft(reviewer)">
      <p>Sharing with someone new replaces the previous reviewer.</p>
      <label>
        Reviewer ID
        <input
          v-model.trim="reviewer"
          name="reviewer"
          autocomplete="off"
          required
          :disabled="busy"
        />
      </label>
      <button :disabled="busy">Share draft</button>
      <button type="button" :disabled="busy" @click="shareDraft(null)">Stop sharing</button>
    </form>
  </section>
</template>

<style scoped>
section {
  overflow-wrap: anywhere;
}
form {
  margin-block: 1rem;
}
input,
textarea {
  display: block;
  width: min(100%, 40ch);
  box-sizing: border-box;
}
blockquote {
  white-space: pre-wrap;
}
</style>
