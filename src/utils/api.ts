import { analyzeMessage, type MessageAnalysis } from '@/utils/message-analysis';

// Put your laptop's IP here when testing on a phone, e.g. http://192.168.1.5:8000
// - Expo web on the same laptop: http://localhost:8000
// - Android emulator:            http://10.0.2.2:8000
// Or create a .env file with: EXPO_PUBLIC_API_URL=http://192.168.1.5:8000
export const API_URL = process.env.EXPO_PUBLIC_API_URL ?? 'http://localhost:8000';

export type CheckResult = {
  analysis: MessageAnalysis;
  source: 'server' | 'offline';
};

function isValid(data: any): data is MessageAnalysis {
  return (
    data &&
    typeof data.score === 'number' &&
    typeof data.risk === 'string' &&
    Array.isArray(data.reasons) &&
    typeof data.advice === 'string'
  );
}

// Sends the message to the PhishGuard backend.
// If the server cannot be reached, it falls back to the basic on-device check so the app never breaks.
export async function checkMessageWithServer(message: string): Promise<CheckResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const response = await fetch(`${API_URL}/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error('Server error');
    const data = await response.json();
    if (!isValid(data)) throw new Error('Bad response');
    return { analysis: data, source: 'server' };
  } catch {
    return { analysis: analyzeMessage(message), source: 'offline' };
  } finally {
    clearTimeout(timer);
  }
}
