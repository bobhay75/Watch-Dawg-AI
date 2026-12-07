# Deep Sentinel preview privacy

The Deep Sentinel preview is a local security posture dashboard inside Watch-Dawg Sensor. Opening the dashboard requires Android device-credential confirmation. The dashboard requires no cloud account. These disclosures cover Deep Sentinel's dashboard and BlackBox evidence. Watch-Dawg Sensor's other features have their own settings and data flows.

## Settings the dashboard reads

The dashboard reads Android-reported security settings for the current Android user. The visible results can include credential presence, permission grants, app identities and signer fingerprints, enabled accessibility services, active device administrators, debugging settings, and default dialer and messaging apps, and packages that declare a notification listener service. It does not access notifications. The dashboard reads these settings when opened or refreshed and when you request a review. On Android 13 and newer, the authenticated remote-access review refreshes the reported accessibility service IDs and declared capabilities while open. Watch-Dawg receives no accessibility events or window content through this review. The unlocked sensor review displays counts from Android camera availability callbacks. It does not open the camera, identify which app may be using it, or retain the callback data. The same review displays the number of recording configurations Android reports, without accessing audio or retaining configuration details. Location review reads Android settings and permission grants without requesting location fixes. While the unlocked review is open, Android location setting changes refresh the status on screen. These updates are not retained or exported. It does not collect the contents of credentials, messages, calls, recordings, photographs, or screens.

The dashboard can display the Android outbound byte counter for the Watch-Dawg
UID since boot. This on-demand snapshot contains no destinations or packet
contents and is excluded from the evidence journal and exports.

Optional Android phone state permission enables active subscription counts and
assignment comparisons, including eSIM counts where Android exposes them. While
the communication review is visible and unlocked, Android subscription changes
can refresh the view. Watch-Dawg compares Android-assigned subscription
references and slot numbers in memory. It clears those references and slots
when the dashboard locks or leaves focus. It reads no phone numbers or ICCIDs.
The references, slot numbers, and counts are excluded from the evidence journal
and exports. Revoke access in Android app permissions.

Default phone and messaging app names and aggregate subscription counts can
be compared on a fresh authenticated review after returning from Android
Settings. Where Android reports a default app change and a visible
subscription change, the screen suggests a low-severity review. The previous
role observations stay in memory while the dashboard activity exists and are
excluded from evidence storage and exports.

Android 15 and newer can report whether Watch-Dawg itself is visible in an
active recording while the authenticated screen-protection review is open.
The app receives a visibility state and never reads recorded screen contents.
This indication is excluded from the evidence journal and exports.

The remote-access review can observe changes to Android's Developer options
and ADB configuration while the review is visible and unlocked. It does not
read debugging traffic or identify connected clients. The configuration
observations stay in memory and are excluded from evidence storage and exports.

## Local records and retention

BlackBox adds an entry when you choose **Record current posture**. The entry includes its sequence, device timestamp, policy version, whether a device credential is configured, and counts of enabled accessibility services and active device administrators. The journal is encrypted with an Android Keystore-backed key and lives in the app's no-backup storage.

The enrolled Managed preview can also record the selected app’s current
suspension state when you choose **Record containment state**. The entry contains
Android’s available or suspended result alongside the posture counts. The
entry and signed export omit the app name, package identifier, UID, signing
fingerprints, and app contents.

Retention defaults to 32 records. You can choose 16, 32, or 128. When the journal exceeds the limit, it drops the oldest records. Reducing retention can permanently remove older records. Export first if you need to preserve them.

## Exporting and removing evidence

**Export signed evidence** asks you to select a storage provider through Android. The JSON export is readable and includes the retained entries and an installation signing-key identifier. A provider you choose may sync that file according to its own settings. Exported copies follow that provider's retention and sharing controls.

Choose **Delete local BlackBox history** from the unlocked dashboard and
confirm to remove the journal entries while keeping the retention setting.
The next record starts a fresh local chain. Existing exports remain readable
wherever you saved them.

Removing Watch-Dawg Sensor or clearing its storage removes local app data and can also remove settings and records from other Watch-Dawg features. Preserve the data you need first. Copies exported to another location must be managed there.

For questions about the preview, use the repository's issue tracker. Send sensitive security or privacy reports through the private reporting route in the [repository security policy](../SECURITY.md).
