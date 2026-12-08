import { USER_CONTENT_PLATFORMS, UserContentPlatform } from '../constants';

export function matchUserContentPlatform(host: string): UserContentPlatform | null {
  const normalized = host.trim().toLowerCase();
  if (!normalized) return null;
  return (
    USER_CONTENT_PLATFORMS.find(
      (entry) => normalized === entry.domain || normalized.endsWith(`.${entry.domain}`),
    ) ?? null
  );
}
