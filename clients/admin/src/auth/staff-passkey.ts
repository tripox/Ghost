import {
  browserSupportsWebAuthn,
  startAuthentication,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import { apiUrl } from '@tryghost/admin-x-framework/helpers';
import { useFetchApi } from '@tryghost/admin-x-framework/hooks';

export { browserSupportsWebAuthn };

export function useStaffPasskey() {
  const fetchApi = useFetchApi();
  const endpoint = apiUrl('/session/passkeys/authentication');

  return async () => {
    const { ceremony, ...optionsJSON } = await fetchApi<
      PublicKeyCredentialRequestOptionsJSON & { ceremony: string }
    >(endpoint, { method: 'POST', sessionExpiryRedirect: false, retry: false });
    const response = await startAuthentication({ optionsJSON });
    await fetchApi(endpoint, {
      method: 'PUT',
      sessionExpiryRedirect: false,
      retry: false,
      body: JSON.stringify({ ceremony, response }),
    });
  };
}
