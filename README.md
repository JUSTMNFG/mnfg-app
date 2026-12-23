# MNFG One Line

## Audio notifications: server setup

The Audio module supports persistent call history, foreground call/message tones, and Web Push notifications.

To activate Web Push delivery, generate one VAPID key pair on a trusted computer:

```bash
npx web-push generate-vapid-keys
```

Add the generated values to the backend service environment (Render) as:

- `VAPID_PUBLIC_KEY` — generated public key
- `VAPID_PRIVATE_KEY` — generated private key (keep secret; never commit or share it)
- `VAPID_SUBJECT` — a valid contact, for example `mailto:admin@example.com`

Keep the same key pair after enabling subscriptions. Changing it requires users to subscribe again. Restart/redeploy the backend after adding the variables.

Users then open Audio and select **Enable Notifications**. The browser must grant Notification permission. On iPhone/iPad, Web Push requires iOS/iPadOS 16.4 or later and the site added to the Home Screen. Browser and operating-system notification settings must also allow alerts.

Custom ringtone/message tones play while the Audio page is active. When the page is in the background or closed, Web Push notifications use the browser/OS notification sound; web browsers do not provide a portable way for a service worker to play a chosen custom ringtone in the background.
