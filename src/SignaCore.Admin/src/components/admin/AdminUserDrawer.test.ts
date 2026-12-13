import { createSSRApp, reactive, ref } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { beforeEach, expect, it, vi } from 'vitest'
import type { AdminIdentitySessionItem, AdminUser } from '../../services/adminApi'

const state = {
  selectedUser: ref<Partial<AdminUser> | null>(null), userDrawerOpen: ref(true), userDrawerTab: ref('sessions'),
  userHistory: ref([]), userHistoryTotal: ref(0), userHistoryLoading: ref(false),
  userSessions: ref<AdminIdentitySessionItem[]>([]), userSessionsTotal: ref(0), userSessionsLoading: ref(false), userSessionRevokingId: ref(''),
  userMeta: reactive({ nickname: '', remark: '' }),
  updateUserMeta: vi.fn(), toggleUser: vi.fn(), closeUserDrawer: vi.fn(), loadUserHistory: vi.fn(),
  loadUserSessions: vi.fn(), revokeUserSession: vi.fn(), openResetPassword: vi.fn(), closeResetPassword: vi.fn(),
  resetUserPassword: vi.fn(), resetPasswordTarget: ref<{ userId: string; username: string } | null>(null),
  resetPasswordForm: reactive({ newPassword: '', confirmation: '' }), resetPasswordSaving: ref(false), resetPasswordError: ref(''),
}
vi.mock('../../composables/admin/useAdminUsers', () => ({ useAdminUsers: () => state }))
import AdminUserDrawer from './AdminUserDrawer.vue'

function session(overrides: Partial<AdminIdentitySessionItem>): AdminIdentitySessionItem {
  return {
    id: 'session', status: 'active', authMethod: 'Password', authTime: 1, lastSeenAt: 2,
    idleExpiresAt: 3, absoluteExpiresAt: 4, revokedAt: null, revocationReason: null, ...overrides,
  }
}

async function renderSessionRows() {
  const html = await renderToString(createSSRApp(AdminUserDrawer))
  return html.split('class="history-row"').slice(1)
}

beforeEach(() => {
  state.selectedUser.value = { userId: 'account-1', username: 'target-user', hasPassword: true, createdAt: 1, isActive: true }
  state.userDrawerTab.value = 'sessions'
  state.userSessionsLoading.value = false
  state.userSessionRevokingId.value = ''
})

// An offline refresh family outlives its session's expiry, so an expired session can still back a
// usable refresh token; revoking it is the only console action that ends such a family.
it('offers revocation for every session that is not already revoked', async () => {
  state.userSessions.value = [
    session({ id: 'active' }),
    session({ id: 'idle', status: 'idleexpired' }),
    session({ id: 'absolute', status: 'absoluteexpired' }),
    session({ id: 'revoked', status: 'revoked', revokedAt: 5, revocationReason: 'logout' }),
  ]

  const rows = await renderSessionRows()

  expect(rows).toHaveLength(4)
  expect(rows.slice(0, 3).every(row => row.includes('撤销会话'))).toBe(true)
  expect(rows[3]).not.toContain('撤销会话')
  expect(rows[3]).toContain('已于')
})

it('explains the surviving refresh token only on an expired, unrevoked session', async () => {
  state.userSessions.value = [
    session({ id: 'active' }),
    session({ id: 'idle', status: 'idleexpired' }),
    session({ id: 'revoked', status: 'revoked', revokedAt: 5, revocationReason: 'logout' }),
  ]

  const rows = await renderSessionRows()

  expect(rows).toHaveLength(3)
  expect(rows[0]).not.toContain('离线刷新令牌')
  expect(rows[1]).toContain('离线刷新令牌')
  expect(rows[2]).not.toContain('离线刷新令牌')
})
