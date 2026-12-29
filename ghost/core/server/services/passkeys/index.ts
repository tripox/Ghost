import { defineService } from '#support/service';

export default defineService('Passkeys', () => {
  const settingsCache = require('../../../shared/settings-cache');
  const PasskeyService = require('./passkey-service');

  return new PasskeyService({
    getSecret: () => settingsCache.get('admin_session_secret'),
    getSiteTitle: () => {
      const title = settingsCache.get('title');
      return typeof title === 'string' ? title : undefined;
    },
  });
});
