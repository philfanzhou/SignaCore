<script setup lang="ts">
import { computed } from "vue";
import { readPolicy, type DelegationRule } from "./delegationPolicy";

const draft = defineModel<string>();
defineProps<{ disabled: boolean }>();
const policy = computed(() => readPolicy(draft.value));

function save(rules: DelegationRule[], enabled = policy.value?.enabled) {
  draft.value = JSON.stringify({ enabled, rules });
}

function edit(index: number, fields: Partial<DelegationRule>) {
  if (!policy.value) return;
  save(policy.value.rules.map((rule, i) => i === index ? { ...rule, ...fields } : rule));
}

function input(event: Event) {
  return (event.target as HTMLInputElement).value;
}
</script>

<template>
  <fieldset v-if="policy" class="delegation" :disabled="disabled">
    <legend>Access token delegation</legend>
    <label>
      <input
        type="checkbox"
        :checked="policy.enabled"
        @change="save(policy.rules, ($event.target as HTMLInputElement).checked)"
      />
      Enable delegation
    </label>
    <small>
      Save and restart to apply. Each pair also needs approved application trust.
      The target must confirm the role. Use explicit scopes and a non-admin role.
    </small>
    <div v-for="(rule, i) in policy.rules" :key="i" class="rule">
      <label>Source application ID
        <input class="console-input" :value="rule.source" @input="edit(i, { source: input($event) })" />
      </label>
      <label>Target application ID
        <input class="console-input" :value="rule.target" @input="edit(i, { target: input($event) })" />
      </label>
      <label>Tenant
        <input class="console-input" :value="rule.tenant" @input="edit(i, { tenant: input($event) })" />
      </label>
      <label>Required role
        <input class="console-input" :value="rule.role" @input="edit(i, { role: input($event) })" />
      </label>
      <label>Scopes (space-separated)
        <input class="console-input" :value="rule.scopes.join(' ')"
          @input="edit(i, { scopes: input($event).split(' ') })"
          @change="edit(i, { scopes: input($event).split(/\s+/).filter(Boolean) })" />
      </label>
      <label>HTTPS role callback (optional)
        <input class="console-input" :value="rule.roleCallback ?? ''" placeholder="Use the target callback"
          @input="edit(i, { roleCallback: input($event) || null })" />
      </label>
      <button type="button" class="console-button secondary"
        @click="save(policy.rules.filter((_, index) => i !== index))">Remove rule {{ i + 1 }}</button>
    </div>
    <button type="button" class="console-button secondary"
      @click="save([...policy.rules, { source: '', target: '', tenant: '', role: '', roleCallback: null, scopes: [] }])">
      Add delegation rule
    </button>
  </fieldset>
  <p v-else role="alert">Cannot read the delegation rules. Reload settings before editing.</p>
</template>

<style scoped>
.delegation, .rule {
  display: grid;
  gap: 12px;
  min-width: 0;
  padding: 16px 0;
  border: 0;
}
.delegation legend { font-weight: 600; }
.rule {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr));
  border-top: 1px solid currentColor;
}
.rule label { display: grid; gap: 4px; min-width: 0; }
.delegation button { justify-self: start; align-self: end; }
</style>
