import { apiClient } from './client'
import type {
  ConsoleAuthPolicy,
  ConsoleIdentity,
  ConsoleLinkStart,
  ConsoleOidcProvider,
  ConsoleOidcProviderInput,
  ConsoleRoleMapping,
  ConsoleRoleMappingInput,
} from './types'

export const consoleAuthApi = {
  policy: () => apiClient.get<ConsoleAuthPolicy>('/console-auth/policy'),
  updatePolicy: (data: Partial<Pick<ConsoleAuthPolicy, 'password_enabled' | 'passkey_enabled' | 'oidc_enabled'>>) =>
    apiClient.put<ConsoleAuthPolicy>('/console-auth/policy', data),

  providers: () => apiClient.get<ConsoleOidcProvider[]>('/console-auth/providers'),
  provider: (id: string) =>
    apiClient.get<ConsoleOidcProvider>(`/console-auth/providers/${id}`),
  createProvider: (data: ConsoleOidcProviderInput) =>
    apiClient.post<ConsoleOidcProvider>('/console-auth/providers', data),
  updateProvider: (id: string, data: Partial<ConsoleOidcProviderInput>) =>
    apiClient.put<ConsoleOidcProvider>(`/console-auth/providers/${id}`, data),
  deleteProvider: (id: string) =>
    apiClient.delete<void>(`/console-auth/providers/${id}`),

  roleMappings: (providerId: string) =>
    apiClient.get<ConsoleRoleMapping[]>(
      `/console-auth/providers/${providerId}/role-mappings`,
    ),
  createRoleMapping: (providerId: string, data: ConsoleRoleMappingInput) =>
    apiClient.post<ConsoleRoleMapping>(
      `/console-auth/providers/${providerId}/role-mappings`,
      data,
    ),
  updateRoleMapping: (
    providerId: string,
    mappingId: string,
    data: ConsoleRoleMappingInput,
  ) =>
    apiClient.put<ConsoleRoleMapping>(
      `/console-auth/providers/${providerId}/role-mappings/${mappingId}`,
      data,
    ),
  deleteRoleMapping: (providerId: string, mappingId: string) =>
    apiClient.delete<void>(
      `/console-auth/providers/${providerId}/role-mappings/${mappingId}`,
    ),

  identities: (userId: string) =>
    apiClient.get<ConsoleIdentity[]>(
      `/console-auth/users/${userId}/identities`,
    ),
  unlinkIdentity: (userId: string, identityId: string) =>
    apiClient.delete<void>(
      `/console-auth/users/${userId}/identities/${identityId}`,
    ),
  startLink: (userId: string, providerId: string) =>
    apiClient.post<ConsoleLinkStart>(
      `/console-auth/users/${userId}/link/${providerId}`,
    ),
}

export default consoleAuthApi
