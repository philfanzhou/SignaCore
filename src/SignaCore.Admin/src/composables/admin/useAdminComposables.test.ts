import { nextTick, ref } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { clearCredential } from '../../services/managementBearer'

const mocks = vi.hoisted(() => ({
  api: {
    getApps: vi.fn(),
    getAppSmsUsers: vi.fn(),
    getAppWechatUsers: vi.fn(),
    getAppLdapUsers: vi.fn(),
    getExchangeTrusts: vi.fn(),
    getSmsProfiles: vi.fn(),
    getLdapDirectories: vi.fn(),
    addAppSmsUser: vi.fn(),
    revokeAppSmsUser: vi.fn(),
    addAppLdapUser: vi.fn(),
    revokeAppLdapUser: vi.fn(),
    revokeAppWechatUser: vi.fn(),
    restoreAppWechatUser: vi.fn(),
    addExchangeTrust: vi.fn(),
    removeExchangeTrust: vi.fn(),
    updateCallback: vi.fn(),
    updateLdapPolicy: vi.fn(),
    updateSmsPolicy: vi.fn(),
    updateWechatPolicy: vi.fn(),
    updateAudienceMode: vi.fn(),
    getAppOidc: vi.fn(),
    updateOidcPolicy: vi.fn(),
    addOidcRedirectUris: vi.fn(),
    removeOidcRedirectUri: vi.fn(),
    createApp: vi.fn(),
    resetAppSecret: vi.fn(),
    deleteApp: vi.fn(),
    getUsers: vi.fn(),
    createUser: vi.fn(),
    createPhoneUser: vi.fn(),
    resetUserPassword: vi.fn(),
    updateUserNickname: vi.fn(),
    updateUserRemark: vi.fn(),
    updateUserStatus: vi.fn(),
    getUserLoginHistory: vi.fn(),
    getUserIdentitySessions: vi.fn(),
    revokeIdentitySession: vi.fn(),
    getAuditLogs: vi.fn(),
    revokeRefreshToken: vi.fn(),
    getSettings: vi.fn(),
    updateSettings: vi.fn(),
    getSettingDiagnostics: vi.fn(),
    getBootstrapSettings: vi.fn(),
    testBootstrapSettings: vi.fn(),
    updateBootstrapSettings: vi.fn(),
  },
  healthGet: vi.fn(),
  isAxiosError: vi.fn(),
  confirm: vi.fn(),
  handleApiError: vi.fn(),
  notify: vi.fn(),
}))

vi.mock('axios', () => ({
  default: {
    isAxiosError: mocks.isAxiosError,
  },
}))

vi.mock('../../services/httpTransport', () => ({
  credentialFreeClient: { get: mocks.healthGet },
}))

vi.mock('../../services/apiClient', () => ({ adminClient: mocks.api }))
vi.mock('../useSession', () => ({ handleApiError: mocks.handleApiError }))
vi.mock('./useAdminFeedback', () => ({ notify: mocks.notify }))
vi.mock('element-plus', () => ({ ElMessageBox: { confirm: mocks.confirm } }))

import type { AdminApp, AdminAppOidc, AdminSettingValue, AdminUser } from '../../services/adminApi'
import { useAdminAppAccess } from './useAdminAppAccess'
import { useAdminAppOidc } from './useAdminAppOidc'
import { useAdminApps } from './useAdminApps'
import { useAdminSecurity } from './useAdminSecurity'
import { useAdminSettings } from './useAdminSettings'
import { useAdminUsers } from './useAdminUsers'

function app(overrides: Partial<AdminApp> = {}): AdminApp {
  return {
    appId: 'orders',
    appName: 'Orders',
    callbackUrl: 'https://orders.example.test/callback',
    callbackExpiresAt: null,
    isActive: true,
    createdAt: 1_700_000_000,
    ldapLoginMode: 'Disabled',
    smsLoginMode: 'ManualApproval',
    smsProfileKey: 'logging',
    wechatLoginMode: 'Disabled',
    audienceMode: 'Shared',
    audience: 'SignaCore.Services',
    ...overrides,
  }
}

/** 未配置过交互式 OIDC 的应用在服务端就是这套值。 */
function oidc(overrides: Partial<AdminAppOidc> = {}): AdminAppOidc {
  return {
    appId: 'orders',
    clientType: 'Confidential',
    allowAuthorizationCode: false,
    allowedScopes: [],
    allowRefreshToken: false,
    identitySessionMaxAgeSeconds: null,
    audienceMode: 'PerApplication',
    redirectUris: [],
    postLogoutRedirectUris: [],
    ...overrides,
  }
}

function user(overrides: Partial<AdminUser> = {}): AdminUser {
  return {
    userId: 'user-1',
    username: 'alice',
    phone: '',
    isActive: true,
    remark: '',
    nickname: null,
    createdAt: 1_700_000_000,
    displayName: 'Alice',
    hasPassword: true,
    ...overrides,
  }
}

const emptyPage = { items: [], total: 0, page: 1, pageSize: 12 }
// 共享审计查询的分页形状：keyset 游标 + totalCount 展示值。
const emptyAuditPage = {
  items: [],
  page: 1,
  pageSize: 15,
  totalCount: 0,
  continuationCursor: null,
  hasNextPage: false,
}

/** loadSettings 触发的诊断刷新是 void 调用；冲刷微任务让它完成。 */
async function flushMicrotasks() {
  await Promise.resolve()
  await Promise.resolve()
}

beforeEach(() => {
  vi.clearAllMocks()
  // Mirrors axios v1: isAxiosError checks the object's own flag, so rejection doubles carrying
  // isAxiosError: true take the axios path exactly like real AxiosError instances.
  mocks.isAxiosError.mockImplementation(
    (error: unknown) => (error as { isAxiosError?: boolean } | null)?.isAxiosError === true)
  for (const method of Object.values(mocks.api)) method.mockResolvedValue(undefined)
  mocks.api.getApps.mockResolvedValue([])
  mocks.api.getAppSmsUsers.mockResolvedValue([])
  mocks.api.getAppWechatUsers.mockResolvedValue([])
  mocks.api.getAppLdapUsers.mockResolvedValue([])
  mocks.api.getExchangeTrusts.mockResolvedValue([])
  mocks.api.getAppOidc.mockResolvedValue(oidc())
  mocks.api.getSmsProfiles.mockResolvedValue([])
  mocks.api.getLdapDirectories.mockResolvedValue([])
  mocks.api.getUsers.mockResolvedValue(emptyPage)
  mocks.api.getUserLoginHistory.mockResolvedValue(emptyPage)
  mocks.api.getUserIdentitySessions.mockResolvedValue(emptyPage)
  mocks.api.revokeIdentitySession.mockResolvedValue({
    success: true,
    message: 'Identity session revoked.',
  })
  mocks.api.getAuditLogs.mockResolvedValue(emptyAuditPage)
  mocks.api.getSettings.mockResolvedValue({
    configurationVersion: 1,
    runningConfigurationVersion: 1,
    restartPending: false,
    items: [],
  })
  mocks.api.getSettingDiagnostics.mockResolvedValue({
    version: 1, runningVersion: 1, issues: [],
  })
  mocks.confirm.mockResolvedValue(true)
})

describe('admin application control plane', () => {
  it('filters, paginates and selects applications', async () => {
    const state = useAdminApps()
    const disabled = app({ appId: 'billing', appName: 'Billing', isActive: false })
    mocks.api.getApps.mockResolvedValue([app(), disabled])

    await state.loadApps()
    expect(state.filteredApps.value).toHaveLength(2)

    state.appQuery.status = 'active'
    expect(state.filteredApps.value.map((item) => item.appId)).toEqual(['orders'])
    expect(state.appPageItems.value.map((item) => item.appId)).toEqual(['orders'])
  })

  it('loads application details and persists configuration and secrets', async () => {
    const state = useAdminApps()
    const selected = app({ callbackExpiresAt: Math.floor(Date.now() / 1000) + 3600 })
    mocks.api.getApps.mockResolvedValue([selected])
    mocks.api.getLdapDirectories.mockResolvedValue([{ key: 'corp', isDefault: true }])
    mocks.api.createApp.mockResolvedValue({ appSecret: 'new-secret' })
    mocks.api.resetAppSecret.mockResolvedValue({ appSecret: 'rotated-secret' })

    await state.openApp(selected)
    expect(state.appDrawerOpen.value).toBe(true)
    expect(state.accessForm.directoryKey).toBe('corp')

    state.appConfig.callbackUrl = '  https://new.example.test/callback '
    state.appConfig.ttlSeconds = 7200
    await state.saveAppConfig()
    expect(mocks.api.updateCallback).toHaveBeenCalledWith('orders', {
      callbackUrl: 'https://new.example.test/callback',
      ttlSeconds: 7200,
      isActive: true,
    })
    expect(mocks.api.updateAudienceMode).toHaveBeenCalledWith('orders', 'Shared')

    state.appModalOpen.value = true
    state.createAppForm.appName = '  Billing  '
    state.createAppForm.callbackUrl = ' https://billing.example.test/callback '
    await state.createApp()
    expect(mocks.api.createApp).toHaveBeenCalledWith({
      appName: 'Billing',
      callbackUrl: 'https://billing.example.test/callback',
      ttlSeconds: 86400,
      clientType: 'Confidential',
    })
    expect(state.secretValue.value).toBe('new-secret')
    expect(state.appActionModal.value).toBe('secret')

    state.secretAcknowledged.value = true
    state.closeActionModal()
    await state.resetAppSecret()
    expect(state.secretValue.value).toBe('rotated-secret')
    expect(state.appActionModal.value).toBe('secret')
  })

  it('sends the host\'s never-expire value for a zero TTL and keeps a never-expiring callback', async () => {
    const state = useAdminApps()
    const never = app({ callbackExpiresAt: null })
    mocks.api.getApps.mockResolvedValue([never])

    await state.openApp(never)
    expect(state.appConfig.ttlSeconds).toBe(0)
    await state.saveAppConfig()
    expect(mocks.api.updateCallback).toHaveBeenCalledWith('orders', expect.objectContaining({ ttlSeconds: -1 }))

    state.appModalOpen.value = true
    state.createAppForm.appName = 'Billing'
    state.createAppForm.callbackUrl = 'https://billing.example.test/callback'
    state.createAppForm.ttlSeconds = 0
    mocks.api.createApp.mockResolvedValue({ appSecret: 'new-secret' })
    await state.createApp()
    expect(mocks.api.createApp).toHaveBeenCalledWith(expect.objectContaining({ ttlSeconds: -1 }))

    state.appConfig.ttlSeconds = ''
    await state.saveAppConfig()
    expect(mocks.api.updateCallback).toHaveBeenLastCalledWith('orders', expect.objectContaining({ ttlSeconds: 0 }))
  })

  it('registers a public client without ever opening the secret modal', async () => {
    const state = useAdminApps()
    mocks.api.getApps.mockResolvedValue([])
    mocks.api.createApp.mockResolvedValue({ appSecret: null })

    // The composable state is a module singleton: start from a known-closed modal.
    state.appActionModal.value = null
    state.appModalOpen.value = true
    state.createAppForm.appName = 'Spa Client'
    state.createAppForm.clientType = 'Public'
    await state.createApp()

    expect(mocks.api.createApp).toHaveBeenCalledWith({
      appName: 'Spa Client',
      callbackUrl: undefined,
      ttlSeconds: 86400,
      clientType: 'Public',
    })
    // A Public client has no secret: the one-time secret modal must not open, and the form
    // returns to the Confidential default for the next registration.
    expect(state.appActionModal.value).toBeNull()
    expect(state.appModalOpen.value).toBe(false)
    expect(state.createAppForm.clientType).toBe('Confidential')
  })

  it('requires an exact application id before deletion and clears the drawer', async () => {
    const state = useAdminApps()
    const selected = app()
    state.selectedApp.value = selected
    state.deleteConfirmId.value = 'wrong-id'
    await state.deleteApp()
    expect(mocks.api.deleteApp).not.toHaveBeenCalled()

    state.deleteConfirmId.value = 'orders'
    await state.deleteApp()
    expect(mocks.api.deleteApp).toHaveBeenCalledWith('orders')
    expect(state.selectedApp.value).toBeNull()
    expect(state.appDrawerOpen.value).toBe(false)
  })

  it('keeps the drawer, modal, and list when deletion answers 409', async () => {
    const state = useAdminApps()
    const selected = app()
    state.selectedApp.value = selected
    state.deleteConfirmId.value = 'orders'
    state.appDrawerOpen.value = true
    state.appActionModal.value = 'delete-app'
    mocks.api.getApps.mockResolvedValue([])
    const conflict = {
      isAxiosError: true,
      response: { status: 409, data: { message: 'App is still referenced.' } },
    }
    mocks.api.deleteApp.mockRejectedValueOnce(conflict)
    mocks.notify.mockClear()
    mocks.api.getApps.mockClear()

    await state.deleteApp()

    expect(mocks.notify).toHaveBeenCalledWith(
      '应用仍被保留期内的交互式授权记录引用，请先停用应用，待记录清理后再删除',
    )
    expect(state.selectedApp.value?.appId).toBe('orders')
    expect(state.appDrawerOpen.value).toBe(true)
    expect(state.appActionModal.value).toBe('delete-app')
    expect(mocks.api.getApps).not.toHaveBeenCalled()
    expect(mocks.handleApiError).not.toHaveBeenCalled()
  })

  it('routes non-409 deletion failures through the shared error handler', async () => {
    const state = useAdminApps()
    state.selectedApp.value = app()
    state.deleteConfirmId.value = 'orders'
    const failure = {
      isAxiosError: true,
      response: { status: 500, data: { message: 'boom' } },
    }
    mocks.api.deleteApp.mockRejectedValueOnce(failure)
    mocks.notify.mockClear()

    await state.deleteApp()

    expect(mocks.notify).not.toHaveBeenCalledWith(
      '应用仍被保留期内的交互式授权记录引用，请先停用应用，待记录清理后再删除',
    )
    expect(mocks.handleApiError).toHaveBeenCalledWith('删除应用失败', failure)
  })
})

describe('admin application access', () => {
  it('loads access sources and handles SMS, LDAP and trust mutations', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppAccess(selected)
    mocks.api.getSmsProfiles.mockResolvedValue([{ key: 'logging', provider: 'Logging' }])
    mocks.api.getLdapDirectories.mockResolvedValue([{ key: 'corp', isDefault: false }])
    mocks.api.getExchangeTrusts.mockResolvedValue([{ sourceAppId: 'portal' }])

    await state.loadAppDetails('orders')
    await nextTick()
    expect(state.smsProfiles.value).toHaveLength(1)
    expect(state.ldapDirectories.value[0].key).toBe('corp')
    expect(state.appSmsUsers.value).toEqual([])

    state.accessForm.phone = '13800138000'
    await state.addSmsUser()
    expect(mocks.api.addAppSmsUser).toHaveBeenCalledWith('orders', '13800138000')
    expect(state.accessForm.phone).toBe('')

    state.accessForm.directoryKey = 'corp'
    state.accessForm.username = ' alice '
    await state.addLdapUser()
    expect(mocks.api.addAppLdapUser).toHaveBeenCalledWith('orders', 'corp', 'alice')

    state.trustSourceAppId.value = ' portal '
    await state.addTrust()
    expect(mocks.api.addExchangeTrust).toHaveBeenCalledWith('orders', 'portal')

    await state.revokeSmsUser('sms-1')
    await state.revokeLdapUser('ldap-1')
    await state.revokeWechatUser('wechat-1')
    await state.restoreWechatUser('wechat-1')
    await state.removeTrust({ sourceAppId: 'portal' } as never)
    expect(mocks.api.revokeAppSmsUser).toHaveBeenCalledWith('orders', 'sms-1')
    expect(mocks.api.revokeAppLdapUser).toHaveBeenCalledWith('orders', 'ldap-1')
    expect(mocks.api.revokeAppWechatUser).toHaveBeenCalledWith('orders', 'wechat-1')
    expect(mocks.api.restoreAppWechatUser).toHaveBeenCalledWith('orders', 'wechat-1')
    expect(mocks.api.removeExchangeTrust).toHaveBeenCalledWith('orders', 'portal')

    state.clearAccess()
    expect(state.appTrusts.value).toEqual([])
  })

  it('rejects invalid access input and respects cancelled confirmations', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppAccess(selected)
    state.accessForm.phone = 'not-a-phone'
    await state.addSmsUser()
    expect(mocks.notify).toHaveBeenCalledWith('请输入有效手机号')

    mocks.confirm.mockRejectedValueOnce('cancel')
    await state.revokeSmsUser('sms-1')
    expect(mocks.api.revokeAppSmsUser).not.toHaveBeenCalled()
  })
})

describe('admin user directory', () => {
  it('loads, filters and creates password and phone accounts', async () => {
    const state = useAdminUsers()
    const active = user()
    const disabled = user({ userId: 'user-2', username: 'bob', isActive: false })
    mocks.api.getUsers.mockResolvedValue({ items: [active, disabled], total: 2, page: 1, pageSize: 12 })

    await state.loadUsers()
    state.userFilters.status = 'disabled'
    expect(state.filteredUsers.value).toEqual([disabled])

    state.createUserForm.username = ' alice '
    state.createUserForm.password = 'password123'
    state.createUserForm.nickname = ' A '
    await state.saveUser()
    expect(mocks.api.createUser).toHaveBeenCalledWith({
      username: 'alice',
      password: 'password123',
      displayName: undefined,
      nickname: 'A',
      remark: undefined,
    })

    state.userMode.value = 'phone'
    state.createUserForm.phone = '13800138000'
    await state.saveUser()
    expect(mocks.api.createPhoneUser).toHaveBeenCalledWith({
      phone: '13800138000',
      displayName: undefined,
      nickname: undefined,
      remark: undefined,
    })
  })

  it('opens history, updates metadata and changes account status', async () => {
    const state = useAdminUsers()
    const selected = user()
    mocks.api.getUserLoginHistory.mockResolvedValue({
      items: [{ eventType: 'Success' }],
      total: 1,
      page: 1,
      pageSize: 10,
    })
    state.openUser(selected)
    await nextTick()
    expect(state.userHistoryTotal.value).toBe(1)
    state.userMeta.nickname = 'Alice A'
    state.userMeta.remark = 'reviewed'
    await state.updateUserMeta('nickname')
    await state.updateUserMeta('remark')
    expect(mocks.api.updateUserNickname).toHaveBeenCalledWith('user-1', 'Alice A')
    expect(mocks.api.updateUserRemark).toHaveBeenCalledWith('user-1', 'reviewed')

    await state.toggleUser(selected)
    expect(mocks.api.updateUserStatus).toHaveBeenCalledWith('user-1', false)
    state.closeUserDrawer()
    expect(state.selectedUser.value).toBeNull()
  })

  it('loads the identity sessions of the selected account', async () => {
    const state = useAdminUsers()
    const session = {
      id: 'session-1',
      status: 'active',
      authMethod: 'Password',
      authTime: 1,
      lastSeenAt: 2,
      idleExpiresAt: 3,
      absoluteExpiresAt: 4,
      revokedAt: null,
      revocationReason: null,
    }
    mocks.api.getUserIdentitySessions.mockResolvedValue({
      items: [session],
      total: 1,
      page: 1,
      pageSize: 20,
    })

    state.openUser(user())
    await nextTick()
    expect(state.userSessionsTotal.value).toBe(1)
    expect(state.userSessions.value).toEqual([session])

    await state.loadUserSessions()
    expect(mocks.api.getUserIdentitySessions).toHaveBeenCalledWith('user-1', {
      page: 1,
      pageSize: 20,
    })
  })

  it('revokes a session after confirmation and reloads the list', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    await nextTick()

    await state.revokeUserSession({
      id: 'session-1',
      status: 'active',
      authMethod: 'Password',
      authTime: 1,
      lastSeenAt: 2,
      idleExpiresAt: 3,
      absoluteExpiresAt: 4,
      revokedAt: null,
      revocationReason: null,
    })
    expect(mocks.api.revokeIdentitySession).toHaveBeenCalledWith('user-1', 'session-1')
    expect(mocks.api.getUserIdentitySessions).toHaveBeenCalled()
    expect(state.userSessionRevokingId.value).toBe('')
  })

  it('does not revoke a session when the confirmation is cancelled', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    await nextTick()
    mocks.confirm.mockRejectedValueOnce(new Error('cancel'))
    mocks.api.revokeIdentitySession.mockClear()

    await state.revokeUserSession({
      id: 'session-1',
      status: 'active',
      authMethod: 'Password',
      authTime: 1,
      lastSeenAt: 2,
      idleExpiresAt: 3,
      absoluteExpiresAt: 4,
      revokedAt: null,
      revocationReason: null,
    })
    expect(mocks.api.revokeIdentitySession).not.toHaveBeenCalled()
  })

  it('surfaces revoke failures through the shared error handler', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    await nextTick()
    mocks.api.revokeIdentitySession.mockRejectedValueOnce(new Error('boom'))

    await state.revokeUserSession({
      id: 'session-1',
      status: 'active',
      authMethod: 'Password',
      authTime: 1,
      lastSeenAt: 2,
      idleExpiresAt: 3,
      absoluteExpiresAt: 4,
      revokedAt: null,
      revocationReason: null,
    })
    expect(mocks.handleApiError).toHaveBeenCalledWith('撤销身份会话失败', expect.anything())
    expect(state.userSessionRevokingId.value).toBe('')
  })
})

describe('admin security and runtime settings', () => {
  it('queries shared audit logs, pages by cursor, and revokes refresh tokens', async () => {
    const state = useAdminSecurity()
    state.auditFilters.action = ' account_created '
    state.auditFilters.targetType = 'account'
    state.auditFilters.targetId = 'user-1'
    mocks.api.getAuditLogs.mockResolvedValue({
      items: [{ id: 'a1', action: 'account_created' }],
      page: 1,
      pageSize: 15,
      totalCount: 20,
      continuationCursor: 'cursor-1',
      hasNextPage: true,
    })
    await state.loadAuditLogs()
    expect(mocks.api.getAuditLogs).toHaveBeenCalledWith({
      action: 'account_created',
      targetType: 'account',
      targetId: 'user-1',
      page: 1,
      pageSize: 15,
      cursor: undefined,
    })

    // 翻到第 2 页必须携带第 1 页返回的游标；返回第 1 页则不带。
    await state.auditNextPage()
    expect(mocks.api.getAuditLogs).toHaveBeenLastCalledWith({
      action: 'account_created',
      targetType: 'account',
      targetId: 'user-1',
      page: 2,
      pageSize: 15,
      cursor: 'cursor-1',
    })
    await state.auditPrevPage()
    expect(mocks.api.getAuditLogs).toHaveBeenLastCalledWith({
      action: 'account_created',
      targetType: 'account',
      targetId: 'user-1',
      page: 1,
      pageSize: 15,
      cursor: undefined,
    })

    await state.revokeToken()
    expect(mocks.notify).toHaveBeenCalledWith('请输入完整 refresh token')
    state.tokenValue.value = ' refresh-token '
    await state.revokeToken()
    expect(mocks.api.revokeRefreshToken).toHaveBeenCalledWith('refresh-token')
    expect(state.tokenModalOpen.value).toBe(false)
  })

  it('loads and saves settings, including guarded bootstrap changes', async () => {
    const state = useAdminSettings()
    const audience: AdminSettingValue = {
      key: 'jwt.audience', valueType: 'string', isRequired: true, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: 'Services',
    }
    const secret: AdminSettingValue = {
      key: 'wechat.app_secret', valueType: 'string', isRequired: false, isSensitive: true,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: null,
    }
    const adminOrigin: AdminSettingValue = {
      key: 'admin_web.allowed_origins', valueType: 'json', isRequired: false, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: '[]',
    }
    const appTitle: AdminSettingValue = {
      key: 'app.title', valueType: 'string', isRequired: true, isSensitive: false,
      hasDefault: true, requiresRestart: true, hasValue: true, source: 'persisted',
      value: 'SignaCore',
    }
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 2, values: [audience, secret, adminOrigin, appTitle] },
      runningVersion: 1,
    })
    await state.loadSettings()
    expect(state.getSettingsForSection('settings-identity').map((setting) => setting.key)).toEqual(['jwt.audience'])
    expect(state.getSettingsForSection('settings-admin').map((setting) => setting.key)).toEqual(['admin_web.allowed_origins', 'app.title'])
    expect(state.formatValue(secret)).toBe('已配置（不会回显）')
    // The stored version (2) leads the running one (1): the console reports restart pending.
    expect(state.restartPending.value).toBe(true)
    state.settingsDraft['jwt.audience'] = 'Orders'
    state.settingsDraft['wechat.app_secret'] = 'new-secret'
    mocks.api.updateSettings.mockResolvedValue({ version: 3 })
    await state.saveSettings(['jwt.audience'])
    expect(mocks.api.updateSettings).toHaveBeenCalledWith(2, [{ key: 'jwt.audience', value: 'Orders' }])
    expect(state.settingsDraft['wechat.app_secret']).toBe('new-secret')
    expect(state.changedSettings.value.map((setting) => setting.key)).toEqual(['wechat.app_secret'])

    mocks.api.getBootstrapSettings.mockResolvedValue({
      provider: 'PostgreSQL', serverVersion: '15', endpoint: 'db', filePath: 'file',
      masterKeyConfigured: true, editable: true, singleInstanceOnly: false,
      scopeNotice: 'restart',
    })
    await state.loadBootstrap()
    expect(state.bootstrapEditable.value).toBe(true)
    expect(state.bootstrapForm.filePath).toBe('')
    await state.testBootstrapSettings()
    expect(mocks.notify).toHaveBeenCalledWith('测试前请确认你理解数据库目标切换影响')
    state.bootstrapForm.confirm = true
    mocks.api.testBootstrapSettings.mockResolvedValue({ message: 'ok', endpoint: 'db' })
    await state.testBootstrapSettings()
    expect(mocks.api.testBootstrapSettings).toHaveBeenCalledWith(expect.objectContaining({
      database: expect.objectContaining({ provider: 'PostgreSQL', serverVersion: '15' }),
      masterKey: null,
    }))
    expect(state.bootstrapMessage.value).toBe('ok 目标：db')

    // The confirmed update assembles the complete connection string through the quoting helper,
    // omits an empty master key, and waits for the restart by watching liveness.
    state.bootstrapForm.host = 'db'
    state.bootstrapForm.port = '5433'
    state.bootstrapForm.database = 'signa;core'
    state.bootstrapForm.username = 'signacore'
    state.bootstrapForm.password = 'a;b'
    mocks.api.updateBootstrapSettings.mockResolvedValue({ restartRequired: true })
    mocks.healthGet
      .mockRejectedValueOnce(new Error('shutting down'))
      .mockResolvedValue({ status: 200 })
    vi.stubGlobal('window', { location: { assign: vi.fn() } })
    await state.saveBootstrapSettings()
    expect(mocks.api.updateBootstrapSettings).toHaveBeenCalledWith({
      database: {
        provider: 'PostgreSQL',
        serverVersion: '15',
        connectionString: 'Host="db";Port=5433;Database="signa;core";Username="signacore";Password="a;b"',
      },
    })
    expect(state.bootstrapRestarting.value).toBe(true)
    vi.unstubAllGlobals()
  })

  it('does not use the bootstrap configuration file as a SQLite database target', async () => {
    const state = useAdminSettings()
    mocks.api.getBootstrapSettings.mockResolvedValue({
      provider: 'SQLite', serverVersion: null, endpoint: 'signacore.db',
      filePath: '/tmp/config/signacore.bootstrap.json',
      masterKeyConfigured: true, editable: true, singleInstanceOnly: true,
      scopeNotice: 'restart',
    })
    await state.loadBootstrap()
    expect(state.bootstrapForm.filePath).toBe('')

    state.bootstrapForm.filePath = '/tmp/data/signacore.db'
    state.bootstrapForm.confirm = true
    mocks.api.testBootstrapSettings.mockResolvedValue({ message: 'ok', endpoint: 'signacore.db' })
    await state.testBootstrapSettings()
    expect(mocks.api.testBootstrapSettings).toHaveBeenCalledWith(expect.objectContaining({
      database: expect.objectContaining({ filePath: '/tmp/data/signacore.db' }),
    }))

    mocks.api.updateBootstrapSettings.mockResolvedValue({ restartRequired: false })
    await state.saveBootstrapSettings()
    expect(mocks.api.updateBootstrapSettings).toHaveBeenCalledWith({
      database: {
        provider: 'SQLite', serverVersion: null,
        connectionString: 'Data Source="/tmp/data/signacore.db"',
      },
    })
  })

  it('ignores an old settings response after a new session loads', async () => {
    const state = useAdminSettings()
    let completeOld!: (value: unknown) => void
    const old = new Promise(resolve => { completeOld = resolve })
    mocks.api.getSettings.mockReturnValueOnce(old)
    const oldLoad = state.loadSettings()

    clearCredential()
    mocks.api.getSettings.mockResolvedValueOnce({
      snapshot: { version: 7, values: [] }, runningVersion: 7,
    })
    await state.loadSettings()
    completeOld({ snapshot: { version: 2, values: [] }, runningVersion: 2 })
    await oldLoad

    expect(state.configurationVersion.value).toBe(7)
    expect(state.settingsError.value).toBe('')
  })

  it('maps the closed update rejections to fixed messages', async () => {
    const state = useAdminSettings()
    state.bootstrapForm.confirm = true

    const rejection = (status: number, errorCode?: string) => ({
      isAxiosError: true,
      response: { status, data: errorCode ? { errorCode } : {} },
      message: 'Request failed',
    })

    mocks.api.updateBootstrapSettings.mockRejectedValue(rejection(401))
    await state.saveBootstrapSettings()
    expect(state.bootstrapError.value).toBe('登录状态无效，请重新登录。')

    mocks.api.updateBootstrapSettings.mockRejectedValue(
      rejection(400, 'signacore.bootstrap.confirmation_required'))
    await state.saveBootstrapSettings()
    expect(state.bootstrapError.value).toContain('勾选确认')

    mocks.api.updateBootstrapSettings.mockRejectedValue(
      rejection(409, 'signacore.bootstrap.not_file_backed'))
    await state.saveBootstrapSettings()
    expect(state.bootstrapError.value).toContain('不是从引导文件启动')

    mocks.api.updateBootstrapSettings.mockRejectedValue(rejection(503))
    await state.saveBootstrapSettings()
    expect(state.bootstrapError.value).toBe('服务暂时无法完成请求，请稍后重试。')
  })

  it('runs diagnostics beside settings and refuses to invent a healthy verdict', async () => {
    const state = useAdminSettings()
    const lokiUri: AdminSettingValue = {
      key: 'loki.uri', valueType: 'string', isRequired: false, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: 'http://loki.example.com',
    }
    const lokiAuthorization: AdminSettingValue = {
      key: 'loki.authorization', valueType: 'string', isRequired: false, isSensitive: true,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: null,
    }
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 4, values: [lokiUri, lokiAuthorization] },
      runningVersion: 4,
    })
    mocks.api.getSettingDiagnostics.mockResolvedValue({
      version: 4,
      runningVersion: 3,
      issues: [{ key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' }],
    })

    await state.loadSettings()
    await flushMicrotasks()

    // Same saved version: the issues are shown as the saved version's verdict, and the
    // saved/running pair is explicit rather than inferred.
    expect(state.diagnosticsCurrent.value).toBe(true)
    expect(state.diagnostics.value?.issues).toEqual([
      { key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' },
    ])
    expect(state.configurationVersion.value).toBe(4)
    expect(state.runningConfigurationVersion.value).toBe(4)
    expect(state.diagnostics.value?.runningVersion).toBe(3)

    // A diagnostics version that no longer matches the loaded settings is never shown as
    // the current version's answer.
    mocks.api.getSettingDiagnostics.mockResolvedValue({
      version: 9, runningVersion: 3, issues: [],
    })
    await state.loadDiagnostics()
    expect(state.diagnosticsCurrent.value).toBe(false)

    // A failed read keeps diagnostics at null with the error recorded — no "no issues" claim.
    mocks.api.getSettingDiagnostics.mockRejectedValue(new Error('boom'))
    await state.loadDiagnostics()
    expect(state.diagnostics.value).toBeNull()
    expect(state.diagnosticsError.value).toContain('boom')
  })

  it('drafts the atomic Loki disable and keeps removals through conflicts', async () => {
    const state = useAdminSettings()
    const lokiUri: AdminSettingValue = {
      key: 'loki.uri', valueType: 'string', isRequired: false, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: 'http://loki.example.com',
    }
    const lokiAuthorization: AdminSettingValue = {
      key: 'loki.authorization', valueType: 'string', isRequired: false, isSensitive: true,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: null,
    }
    const allowNoAuthentication: AdminSettingValue = {
      key: 'loki.allow_no_authentication', valueType: 'boolean', isRequired: false, isSensitive: false,
      hasDefault: true, requiresRestart: true, hasValue: true, source: 'default',
      value: 'false',
    }
    const group = [lokiUri, lokiAuthorization, allowNoAuthentication]
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 2, values: group },
      runningVersion: 2,
    })
    mocks.api.getSettingDiagnostics.mockResolvedValue({
      version: 2, runningVersion: 2, issues: [
        { key: 'loki.authorization', errorCode: 'signacore.setting.required' },
      ],
    })
    await state.loadSettings()
    await flushMicrotasks()

    // Drafting the disable restores the loaded values so no string change competes with it,
    // and an empty sensitive draft still means "keep".
    state.settingsDraft['loki.uri'] = 'https://loki.example.com'
    state.draftLokiDisable()
    expect(state.lokiDisablePending.value).toBe(true)
    for (const key of ['loki.uri', 'loki.authorization', 'loki.allow_no_authentication']) {
      expect(state.isRemovalPending(key)).toBe(true)
    }
    expect(state.settingsDraft['loki.uri']).toBe('http://loki.example.com')
    expect(state.changedSettings.value).toEqual([])

    // The whole group is submitted as null in one batch; a 409 keeps the whole draft.
    mocks.api.updateSettings.mockRejectedValue({
      isAxiosError: true, response: { status: 409, data: {} }, message: 'conflict',
    })
    await state.saveSettings(group.map((setting) => setting.key))
    expect(mocks.api.updateSettings).toHaveBeenCalledWith(2, [
      { key: 'loki.uri', value: null },
      { key: 'loki.authorization', value: null },
      { key: 'loki.allow_no_authentication', value: null },
    ])
    expect(state.lokiDisablePending.value).toBe(true)

    // Undo restores editing; a committed save clears exactly the submitted removals.
    state.cancelRemoval('loki.uri')
    expect(state.isRemovalPending('loki.uri')).toBe(false)
    expect(state.isRemovalPending('loki.authorization')).toBe(true)

    state.draftLokiDisable()
    mocks.api.updateSettings.mockResolvedValue({ version: 3 })
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 3, values: [] }, runningVersion: 2,
    })
    await state.saveSettings(group.map((setting) => setting.key))
    expect(state.lokiDisablePending.value).toBe(false)
    expect(state.isRemovalPending('loki.authorization')).toBe(false)
  })

  it('submits the explicit opt-in switch as a Boolean draft beside the endpoint', async () => {
    const state = useAdminSettings()
    const lokiUri: AdminSettingValue = {
      key: 'loki.uri', valueType: 'string', isRequired: false, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: false, source: 'default',
      value: null,
    }
    const allowNoAuthentication: AdminSettingValue = {
      key: 'loki.allow_no_authentication', valueType: 'boolean', isRequired: false, isSensitive: false,
      hasDefault: true, requiresRestart: true, hasValue: true, source: 'default',
      value: 'false',
    }
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 6, values: [lokiUri, allowNoAuthentication] },
      runningVersion: 6,
    })
    await state.loadSettings()
    await flushMicrotasks()

    // Starting from no Loki configuration, the operator saves the plain-HTTP endpoint and the
    // explicit no-authentication opt-in in one batch; the sensitive authorization draft stays
    // empty ("keep", never null). Plain HTTP needs no transport switch any more.
    state.settingsDraft['loki.uri'] = 'http://loki.example.com:3100'
    state.settingsDraft['loki.allow_no_authentication'] = 'true'
    mocks.api.updateSettings.mockResolvedValue({ version: 7 })
    await state.saveSettings(['loki.uri', 'loki.authorization', 'loki.allow_no_authentication'])
    expect(mocks.api.updateSettings).toHaveBeenCalledWith(6, [
      { key: 'loki.uri', value: 'http://loki.example.com:3100' },
      { key: 'loki.allow_no_authentication', value: 'true' },
    ])
  })

  it('maps a definite 400 to the closed per-key messages and preserves drafts', async () => {
    const state = useAdminSettings()
    const lokiUri: AdminSettingValue = {
      key: 'loki.uri', valueType: 'string', isRequired: false, isSensitive: false,
      hasDefault: false, requiresRestart: true, hasValue: true, source: 'persisted',
      value: 'http://loki.example.com',
    }
    mocks.api.getSettings.mockResolvedValue({
      snapshot: { version: 5, values: [lokiUri] },
      runningVersion: 5,
    })
    await state.loadSettings()
    await flushMicrotasks()

    state.settingsDraft['loki.uri'] = 'http://other-loki.example.com'
    mocks.api.updateSettings.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 400,
        data: {
          errorCode: 'management.request.invalid',
          validationErrors: [
            { key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' },
          ],
        },
      },
      message: 'bad request',
    })

    await state.saveSettings(['loki.uri'])

    expect(state.saveValidationErrors.value).toEqual([
      { key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' },
    ])
    expect(state.validationErrorDescription(
      { key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' }),
    ).toContain('loki.uri')
    expect(state.validationErrorDescription(
      { key: 'loki.uri', errorCode: 'signacore.setting.base_url_invalid' }),
    ).toContain('absolute URL')
    expect(state.validationErrorDescription(
      { key: null, errorCode: 'signacore.setting.runtime_invalid' }),
    ).toContain('a setting')
    // The draft survives a validation rejection; the shared error handler is not used.
    expect(state.settingsDraft['loki.uri']).toBe('http://other-loki.example.com')
    expect(mocks.handleApiError).not.toHaveBeenCalled()

    // The next save clears the stale rejection list before it runs.
    mocks.api.updateSettings.mockResolvedValue({ version: 6 })
    await state.saveSettings(['loki.uri'])
    expect(state.saveValidationErrors.value).toBeNull()
  })

  it('maps the sms bypass phone rejection code and keeps the unknown-code fallback', () => {
    const state = useAdminSettings()

    const description = state.validationErrorDescription(
      { key: 'sms.bypass_phones', errorCode: 'signacore.setting.bypass_phone_invalid' },
    )
    expect(description).toContain('sms.bypass_phones')
    expect(description).toContain('mainland China mobile number')

    // Unknown codes keep the generic closed-rule sentence; the mapping never interpolates values.
    expect(state.validationErrorDescription(
      { key: 'sms.bypass_phones', errorCode: 'signacore.setting.unmapped_code' }),
    ).toContain('The value was rejected by a fixed settings rule.')
  })

  it('maps the additional callback claim name rejection code', () => {
    const state = useAdminSettings()

    const description = state.validationErrorDescription(
      { key: 'callback.additional_custom_claims', errorCode: 'signacore.setting.custom_claim_invalid' },
    )
    expect(description).toContain('callback.additional_custom_claims')
    expect(description).toContain('must not be a claim SignaCore writes itself')
  })
})

describe('interactive OIDC client configuration', () => {
  function axiosRejection(status: number, message: string) {
    return {
      isAxiosError: true,
      response: { status, data: { message } },
      message: 'Request failed',
    }
  }

  it('shows an application that predates interactive configuration as not enabled', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)

    await state.loadOidc('orders')

    expect(mocks.api.getAppOidc).toHaveBeenCalledWith('orders')
    expect(state.oidcConfig.value.clientType).toBe('Confidential')
    expect(state.oidcConfig.value.allowAuthorizationCode).toBe(false)
    expect(state.oidcConfig.value.redirectUris).toEqual([])
    expect(state.oidcConfig.value.postLogoutRedirectUris).toEqual([])
    expect(state.isPublicClient.value).toBe(false)
    expect(state.oidcError.value).toBe('')
  })

  it('reflects the reloaded configuration after enabling the code flow', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    mocks.api.getAppOidc.mockResolvedValueOnce(oidc({
      redirectUris: [{ id: 'reg-1', kind: 'Redirect', uri: 'https://bff.example.test/signin-oidc' }],
    }))
    await state.loadOidc('orders')

    mocks.api.getAppOidc.mockResolvedValueOnce(oidc({
      allowAuthorizationCode: true,
      allowedScopes: ['openid', 'profile'],
      redirectUris: [{ id: 'reg-1', kind: 'Redirect', uri: 'https://bff.example.test/signin-oidc' }],
    }))
    state.oidcPolicyForm.allowAuthorizationCode = true
    state.oidcPolicyForm.allowedScopes = 'openid profile'
    state.oidcPolicyForm.identitySessionMaxAgeSeconds = 3600
    await state.saveOidcPolicy()

    expect(mocks.api.updateOidcPolicy).toHaveBeenCalledWith('orders', {
      clientType: 'Confidential',
      allowAuthorizationCode: true,
      allowedScopes: ['openid', 'profile'],
      allowRefreshToken: false,
      identitySessionMaxAgeSeconds: 3600,
    })
    expect(state.oidcConfig.value.allowAuthorizationCode).toBe(true)
    expect(state.oidcPolicyForm.allowedScopes).toBe('openid profile')
  })

  it('shows the rejection message verbatim and returns to the state before the save', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    await state.loadOidc('orders')
    const rejection = 'Enabling the authorization code flow requires at least one redirect URI.'
    mocks.api.updateOidcPolicy.mockRejectedValueOnce(axiosRejection(400, rejection))

    state.oidcPolicyForm.allowAuthorizationCode = true
    await state.saveOidcPolicy()

    expect(state.oidcError.value).toBe(rejection)
    expect(state.oidcPolicyForm.allowAuthorizationCode).toBe(false)
    expect(state.oidcConfig.value.allowAuthorizationCode).toBe(false)
  })

  it('submits each kind under its own registration and deletes by registration id', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    await state.loadOidc('orders')

    state.redirectUriDraft.value = '  https://BFF.example.test:8443/Signin-Oidc/  '
    await state.addRedirectUri('Redirect')
    state.postLogoutUriDraft.value = 'https://bff.example.test/signout'
    await state.addRedirectUri('PostLogout')

    // 除首尾空白外逐字符原样提交：不补尾斜杠、不小写化、不补默认端口。
    expect(mocks.api.addOidcRedirectUris).toHaveBeenNthCalledWith(1, 'orders', 'Redirect', [
      'https://BFF.example.test:8443/Signin-Oidc/',
    ])
    expect(mocks.api.addOidcRedirectUris).toHaveBeenNthCalledWith(2, 'orders', 'PostLogout', [
      'https://bff.example.test/signout',
    ])
    expect(state.redirectUriDraft.value).toBe('')
    expect(state.postLogoutUriDraft.value).toBe('')

    await state.removeRedirectUri({ id: 'reg-1', kind: 'Redirect', uri: 'https://bff.example.test/signin-oidc' })
    expect(mocks.api.removeOidcRedirectUri).toHaveBeenCalledWith('orders', 'reg-1')
  })

  it('never writes between the claims callback and the redirect registrations', async () => {
    const state = useAdminApps()
    const selected = app({ callbackUrl: 'https://claims.example.test/permissions' })
    mocks.api.getApps.mockResolvedValue([selected])
    mocks.api.getAppOidc.mockResolvedValue(oidc({
      redirectUris: [{ id: 'reg-1', kind: 'Redirect', uri: 'https://bff.example.test/signin-oidc' }],
    }))

    await state.openApp(selected)
    await nextTick()

    // 抽屉里的两份表单各自独立：任何一侧的值都不会预填到另一侧。
    expect(state.appConfig.callbackUrl).toBe('https://claims.example.test/permissions')
    expect(state.redirectUriDraft.value).toBe('')
    expect(state.oidcConfig.value.redirectUris[0].uri).toBe('https://bff.example.test/signin-oidc')

    state.redirectUriDraft.value = 'https://bff.example.test/second'
    await state.addRedirectUri('Redirect')
    expect(mocks.api.updateCallback).not.toHaveBeenCalled()
    expect(state.appConfig.callbackUrl).toBe('https://claims.example.test/permissions')

    state.appConfig.callbackUrl = 'https://claims.example.test/changed'
    await state.saveAppConfig()
    expect(mocks.api.addOidcRedirectUris).toHaveBeenCalledTimes(1)
    expect(mocks.api.updateOidcPolicy).not.toHaveBeenCalled()
  })

  it('submits explicit Public code enablement without refresh', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    mocks.api.getAppOidc.mockResolvedValueOnce(oidc({
      clientType: 'Public', audienceMode: 'PerApplication', allowedScopes: ['openid'],
    }))
    mocks.api.getAppOidc.mockResolvedValueOnce(oidc({
      clientType: 'Public', audienceMode: 'PerApplication', allowAuthorizationCode: true,
    }))

    await state.loadOidc('orders')
    expect(state.isPublicClient.value).toBe(true)

    state.oidcPolicyForm.allowAuthorizationCode = true
    await state.saveOidcPolicy()

    expect(mocks.api.updateOidcPolicy).toHaveBeenCalledWith('orders', {
      clientType: 'Public',
      allowAuthorizationCode: true,
      allowedScopes: ['openid'],
      allowRefreshToken: false,
      identitySessionMaxAgeSeconds: null,
    })
    expect(state.oidcConfig.value.allowAuthorizationCode).toBe(true)
  })

  it('drops uncommitted edits when the administrator cancels', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    mocks.api.getAppOidc.mockResolvedValueOnce(oidc({
      allowAuthorizationCode: true,
      allowedScopes: ['openid'],
      allowRefreshToken: true,
      identitySessionMaxAgeSeconds: 1800,
    }))
    await state.loadOidc('orders')

    state.oidcPolicyForm.allowAuthorizationCode = false
    state.oidcPolicyForm.allowedScopes = 'openid profile email'
    state.oidcPolicyForm.allowRefreshToken = false
    state.oidcPolicyForm.identitySessionMaxAgeSeconds = 60
    state.redirectUriDraft.value = 'https://bff.example.test/unsubmitted'
    state.resetPolicyForm()

    expect(state.oidcPolicyForm.allowAuthorizationCode).toBe(true)
    expect(state.oidcPolicyForm.allowedScopes).toBe('openid')
    expect(state.oidcPolicyForm.allowRefreshToken).toBe(true)
    expect(state.oidcPolicyForm.identitySessionMaxAgeSeconds).toBe(1800)
    expect(state.redirectUriDraft.value).toBe('')
    expect(mocks.api.updateOidcPolicy).not.toHaveBeenCalled()
  })

  it('routes an expired session through the shared unauthorized handler', async () => {
    const selected = ref<AdminApp | null>(app())
    const state = useAdminAppOidc(selected)
    mocks.api.getAppOidc.mockRejectedValueOnce(axiosRejection(401, 'Unauthorized'))

    await state.loadOidc('orders')

    expect(mocks.handleApiError).toHaveBeenCalledWith(
      '加载交互式 OIDC 配置失败',
      expect.objectContaining({ isAxiosError: true }),
    )
  })
})


describe('administrator password reset', () => {
  beforeEach(() => {
    const state = useAdminUsers()
    state.closeUserDrawer()
    mocks.api.getUserLoginHistory.mockResolvedValue({ items: [], total: 0 })
    mocks.api.getUserIdentitySessions.mockResolvedValue({ items: [], total: 0 })
    mocks.api.resetUserPassword.mockReset()
  })

  it.each(['x', 'lowercase1', 'UPPERCASE1', 'LettersOnly', ' weak '])(
    'submits a confirmed password that bypasses the normal policy: %j', async (password) => {
      const state = useAdminUsers()
      state.openUser(user())
      state.openResetPassword()
      state.resetPasswordForm.newPassword = state.resetPasswordForm.confirmation = password
      mocks.api.resetUserPassword.mockResolvedValue({ success: true, message: 'Password reset.' })
      await state.resetUserPassword()
      expect(mocks.api.resetUserPassword).toHaveBeenCalledWith(user().userId, password)
      expect(state.resetPasswordTarget.value).toBeNull()
      expect(state.resetPasswordForm).toEqual({ newPassword: '', confirmation: '' })
    },
  )

  it('rejects missing or mismatched confirmation, sends only the exact new password, and clears on success', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    state.openResetPassword()
    await state.resetUserPassword()
    expect(mocks.api.resetUserPassword).not.toHaveBeenCalled()
    state.resetPasswordForm.newPassword = ' New-Password-123 '
    state.resetPasswordForm.confirmation = 'different'
    await state.resetUserPassword()
    expect(state.resetPasswordError.value).toBe('Passwords do not match.')
    state.resetPasswordForm.confirmation = state.resetPasswordForm.newPassword
    mocks.api.resetUserPassword.mockResolvedValue({ success: true, message: 'Password reset.' })
    await state.resetUserPassword()
    expect(mocks.api.resetUserPassword).toHaveBeenCalledWith(user().userId, ' New-Password-123 ')
    expect(state.resetPasswordTarget.value).toBeNull()
    expect(state.resetPasswordForm).toEqual({ newPassword: '', confirmation: '' })
  })

  it('blocks duplicate submissions, fixes the target, and ignores old completions after switching accounts', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    state.openResetPassword()
    state.resetPasswordForm.newPassword = state.resetPasswordForm.confirmation = 'First-Password-123'
    let resolve!: (value: unknown) => void
    mocks.api.resetUserPassword.mockReturnValue(new Promise(r => { resolve = r }))
    const pending = state.resetUserPassword()
    await state.resetUserPassword()
    expect(mocks.api.resetUserPassword).toHaveBeenCalledTimes(1)
    state.openUser(user({ userId: 'second', username: 'second' }))
    expect(state.resetPasswordForm.newPassword).toBe('')
    state.openResetPassword()
    state.resetPasswordForm.newPassword = 'Second-Password-456'
    resolve({ success: true })
    await pending
    expect(state.resetPasswordTarget.value?.userId).toBe('second')
    expect(state.resetPasswordForm.newPassword).toBe('Second-Password-456')
    expect(state.resetPasswordSaving.value).toBe(false)
  })

  it('shows the standard failure and clears on cancel, close and opening a non-password account', async () => {
    const state = useAdminUsers()
    state.openUser(user())
    state.openResetPassword()
    state.resetPasswordForm.newPassword = state.resetPasswordForm.confirmation = 'New-Password-123'
    mocks.api.resetUserPassword.mockRejectedValue(new Error('Reset unavailable.'))
    await state.resetUserPassword()
    expect(state.resetPasswordError.value).toBe('Reset unavailable.')
    expect(state.resetPasswordSaving.value).toBe(false)
    state.closeResetPassword()
    expect(state.resetPasswordForm.newPassword).toBe('')
    state.openResetPassword()
    state.resetPasswordForm.newPassword = 'Discard-Password-123'
    state.closeUserDrawer()
    expect(state.resetPasswordTarget.value).toBeNull()
    expect(state.resetPasswordForm.newPassword).toBe('')
    state.openUser(user({ hasPassword: false }))
    state.openResetPassword()
    expect(state.resetPasswordTarget.value).toBeNull()
  })
})
