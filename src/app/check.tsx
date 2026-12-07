import { useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import { BrandHeader, Card, Page, PageHeading, PrimaryButton, RiskBadge } from '@/components/spamcheck-ui';
import { useAppLanguage } from '@/context/app-language';
import { useAppTheme } from '@/context/app-theme';
import { useScanHistory } from '@/context/scan-history';
import { checkMessageWithServer } from '@/utils/api';
import type { MessageAnalysis } from '@/utils/message-analysis';

const sampleMessage =
  'URGENT: Your parcel is on hold. Click the link to verify your account and pay the delivery fee.';

export default function CheckScreen() {
  const [message, setMessage] = useState('');
  const [analysis, setAnalysis] = useState<MessageAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [offline, setOffline] = useState(false);
  const { colors } = useAppTheme();
  const { t } = useAppLanguage();
  const { addScan } = useScanHistory();

  const checkMessage = async () => {
    const trimmed = message.trim();
    if (!trimmed || loading) return;
    setLoading(true);
    try {
      const { analysis: result, source } = await checkMessageWithServer(trimmed);
      setAnalysis(result);
      setOffline(source === 'offline');
      addScan({ ...result, message: trimmed.slice(0, 100) });
    } finally {
      setLoading(false);
    }
  };

  return (
    <Page>
      <BrandHeader />
      <PageHeading
        eyebrow={t('MESSAGE CHECK')}
        title={t('Let’s take a closer look.')}
        subtitle={t('Paste a message or link. We’ll highlight common warning signs and suggest what to do next.')}
      />

      <Card>
        <View style={styles.inputHeading}>
          <Text style={[styles.label, { color: colors.text }]}>{t('Suspicious message')}</Text>
          <Text style={[styles.counter, { color: colors.muted }]}>{message.length}/1000</Text>
        </View>
        <TextInput
          accessibilityLabel={t('Suspicious message to check')}
          value={message}
          onChangeText={(value) => {
            setMessage(value);
            setAnalysis(null);
            setOffline(false);
          }}
          placeholder={t('Paste the message or link here…')}
          placeholderTextColor={colors.muted}
          multiline
          maxLength={1000}
          textAlignVertical="top"
          style={[
            styles.messageInput,
            { color: colors.text, backgroundColor: colors.background, borderColor: colors.border },
          ]}
        />
        <Pressable
          accessibilityRole="button"
          onPress={() => {
            setMessage(sampleMessage);
            setAnalysis(null);
            setOffline(false);
          }}
          style={({ pressed }) => [styles.sampleButton, pressed && { opacity: 0.65 }]}>
          <Text style={[styles.sampleText, { color: colors.primary }]}>{t('Try a sample message')}</Text>
        </Pressable>
        <PrimaryButton
          label={loading ? t('Checking…') : t('Check this message')}
          onPress={checkMessage}
          disabled={!message.trim() || loading}
        />
        <Text style={[styles.privacyNote, { color: colors.muted }]}>
          {t('Your message is sent to the PhishGuard server only to calculate the risk score.')}
        </Text>
        <Text style={[styles.disclaimer, { color: colors.muted }]}>
          {t('The analyzer recognizes English warning phrases only. Translated screens do not mean messages in other languages are analyzed accurately.')}
        </Text>
      </Card>

      {analysis && (
        <Card style={styles.resultCard}>
          <View style={styles.resultHeader}>
            <View>
              <Text style={[styles.resultEyebrow, { color: colors.muted }]}>{t('YOUR CHECK RESULT')}</Text>
              <Text style={[styles.resultTitle, { color: colors.text }]}>{analysis.score}% {t('risk score')}</Text>
            </View>
            <RiskBadge risk={analysis.risk} />
          </View>
          <View style={[styles.progressTrack, { backgroundColor: colors.surfaceAlt }]}>
            <View
              style={[
                styles.progressFill,
                {
                  width: `${analysis.score}%`,
                  backgroundColor:
                    analysis.risk === 'High risk'
                      ? colors.danger
                      : analysis.risk === 'Be cautious'
                        ? colors.warning
                        : colors.success,
                },
              ]}
            />
          </View>
          <Text style={[styles.sectionLabel, { color: colors.text }]}>{t('What stood out')}</Text>
          {analysis.reasons.map((reason) => (
            <View key={reason} style={styles.reasonRow}>
              <Text style={[styles.bullet, { color: colors.primary }]}>•</Text>
              <Text style={[styles.reasonText, { color: colors.muted }]}>{t(reason)}</Text>
            </View>
          ))}
          <View style={[styles.adviceBox, { backgroundColor: colors.primarySoft }]}>
            <Text style={[styles.sectionLabel, { color: colors.text }]}>{t('What to do next')}</Text>
            <Text style={[styles.adviceText, { color: colors.muted }]}>{t(analysis.advice)}</Text>
          </View>
          <Text style={[styles.disclaimer, { color: colors.muted }]}>
            {t('This is a rule-based estimate, not a guarantee. When in doubt, verify through an official channel.')}
          </Text>
          {offline && (
            <Text style={[styles.disclaimer, { color: colors.danger }]}>
              {t('Server not reachable, so a basic on-device check was used.')}
            </Text>
          )}
        </Card>
      )}
    </Page>
  );
}

const styles = StyleSheet.create({
  inputHeading: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  label: { fontSize: 14, fontWeight: '700' },
  counter: { fontSize: 11 },
  messageInput: {
    minHeight: 180,
    borderWidth: 1,
    borderRadius: 14,
    padding: 14,
    fontSize: 15,
    lineHeight: 22,
  },
  sampleButton: { alignSelf: 'flex-start', paddingVertical: 4 },
  sampleText: { fontSize: 13, fontWeight: '700' },
  privacyNote: { fontSize: 11, lineHeight: 16, textAlign: 'center' },
  resultCard: { gap: 14 },
  resultHeader: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 8 },
  resultEyebrow: { fontSize: 10, fontWeight: '800', letterSpacing: 1 },
  resultTitle: { fontSize: 21, fontWeight: '800', marginTop: 4 },
  progressTrack: { height: 8, borderRadius: 9, overflow: 'hidden' },
  progressFill: { height: '100%', borderRadius: 9 },
  sectionLabel: { fontSize: 14, fontWeight: '800' },
  reasonRow: { flexDirection: 'row', gap: 8, alignItems: 'flex-start' },
  bullet: { fontSize: 18, lineHeight: 20 },
  reasonText: { flex: 1, fontSize: 13, lineHeight: 19 },
  adviceBox: { borderRadius: 14, padding: 13, gap: 6 },
  adviceText: { fontSize: 13, lineHeight: 20 },
  disclaimer: { fontSize: 11, lineHeight: 16 },
});
