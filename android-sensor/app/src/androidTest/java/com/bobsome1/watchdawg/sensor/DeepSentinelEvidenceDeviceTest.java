package com.bobsome1.watchdawg.sensor;

import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;
import android.test.InstrumentationTestCase;
import android.util.Base64;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Signature;
import java.util.Arrays;
import javax.crypto.Cipher;

@SuppressWarnings("deprecation")
public final class DeepSentinelEvidenceDeviceTest extends InstrumentationTestCase {
    @DeviceCredentialFixture
    public void testSeedEvidenceForRebootSmoke() throws Exception {
        if (Build.VERSION.SDK_INT != 26) return;
        Context storage = rebootStorage();
        DeepSentinelEvidence evidence = DeepSentinelEvidence.INSTANCE;
        assertTrue(evidence.history(storage).isEmpty());
        evidence.retain(storage, 2);
        evidence.append(storage, new DeepSentinelEvidence.Posture(false, 3, 2));
    }

    @DeviceCredentialFixture
    public void testRecoverEvidenceAfterRebootSmoke() throws Exception {
        if (Build.VERSION.SDK_INT != 26) return;
        Context storage = rebootStorage();
        DeepSentinelEvidence evidence = DeepSentinelEvidence.INSTANCE;
        try {
            assertEquals(2, evidence.status(storage).getRetention());
            assertEquals(1, evidence.history(storage).size());
            assertEquals(new DeepSentinelEvidence.Posture(false, 3, 2),
                    evidence.history(storage).get(0).getPosture());
            assertNotNull(evidence.signedExport(storage));
        } finally {
            Files.deleteIfExists(new File(storage.getNoBackupFilesDir(), "deep-sentinel-evidence-v1").toPath());
            Files.deleteIfExists(storage.getNoBackupFilesDir().toPath());
        }
    }

    private Context rebootStorage() throws IOException {
        assertTrue("Use only a disposable emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        Context app = getInstrumentation().getTargetContext();
        File directory = new File(app.getNoBackupFilesDir(), "reboot-smoke");
        Files.createDirectories(directory.toPath());
        return new ContextWrapper(app) {
            @Override
            public File getNoBackupFilesDir() {
                return directory;
            }
        };
    }

    public void testEncryptedRecordRetentionAndSignedExport() throws Exception {
        Context app = getInstrumentation().getTargetContext();
        File directory = Files.createTempDirectory(app.getCacheDir().toPath(), "evidence-").toFile();
        Context storage = new ContextWrapper(app) {
            @Override
            public File getNoBackupFilesDir() {
                return directory;
            }
        };
        File journal = new File(directory, "deep-sentinel-evidence-v1");
        DeepSentinelEvidence evidence = DeepSentinelEvidence.INSTANCE;
        try {
            DeepSentinelEvidence.Posture posture = new DeepSentinelEvidence.Posture(true, 2, 1);
            evidence.retain(storage, 2);
            assertFalse(evidence.status(storage).getHasRecords());
            assertEquals(2, evidence.status(storage).getRetention());
            evidence.append(storage, posture);
            byte[] firstExport = evidence.signedExport(storage);
            evidence.append(storage, posture);
            evidence.append(storage, posture);
            assertEquals(2L, evidence.history(storage).get(0).getSequence());

            byte[] retainedExport = evidence.signedExport(storage);
            JSONObject envelope = new JSONObject(new String(retainedExport, java.nio.charset.StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance(DeviceIdentity.ALGORITHM);
            signature.initVerify(DeviceIdentity.publicKey());
            signature.update(Base64.decode(envelope.getString("signed_payload"), Base64.NO_WRAP));
            assertTrue(signature.verify(Base64.decode(envelope.getString("signature"), Base64.NO_WRAP)));

            // Recreate the prior encrypted array format with the already-installed journal key.
            JSONObject exported = new JSONObject(new String(Base64.decode(envelope.getString("signed_payload"),
                    Base64.NO_WRAP), java.nio.charset.StandardCharsets.UTF_8));
            assertFalse(exported.getJSONArray("records").getJSONObject(0).has("boot_count"));
            assertFalse(exported.getJSONArray("records").getJSONObject(0).has("elapsed_ms"));
            KeyStore keys = KeyStore.getInstance("AndroidKeyStore");
            keys.load(null);
            Cipher legacyCipher = Cipher.getInstance("AES/GCM/NoPadding");
            legacyCipher.init(Cipher.ENCRYPT_MODE, keys.getKey("watchdawg.deep-sentinel.evidence.v1", null));
            legacyCipher.updateAAD(exported.getString("format").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] ciphertext = legacyCipher.doFinal(exported.getJSONArray("records").toString()
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] iv = legacyCipher.getIV();
            byte[] legacyJournal = Arrays.copyOf(iv, iv.length + ciphertext.length);
            System.arraycopy(ciphertext, 0, legacyJournal, iv.length, ciphertext.length);
            Files.write(journal.toPath(), legacyJournal);
            assertEquals(2L, evidence.history(storage).get(0).getSequence());
            assertEquals(2, evidence.history(storage).size());

            evidence.retain(storage, 2);
            File blockedTemporaryPath = new File(directory, journal.getName() + ".tmp");
            byte[] previousCiphertext = Files.readAllBytes(journal.toPath());
            try {
                evidence.append(storage, posture, null, () -> false);
                fail("Expired authorization must reject a record append");
            } catch (IllegalStateException expected) {
                assertEquals("The owner review expired", expected.getMessage());
            }
            try {
                evidence.retain(storage, 1, () -> false);
                fail("Expired authorization must reject a retention reduction");
            } catch (IllegalStateException expected) {
                assertEquals("The owner review expired", expected.getMessage());
            }
            assertTrue(Arrays.equals(previousCiphertext, Files.readAllBytes(journal.toPath())));
            assertFalse(blockedTemporaryPath.exists());
            assertTrue(blockedTemporaryPath.mkdir());
            try {
                evidence.retain(storage, 1);
                fail("Retention must report an error when the journal cannot be replaced");
            } catch (Exception expected) {
                assertTrue(expected instanceof IOException);
                assertTrue(Arrays.equals(previousCiphertext, Files.readAllBytes(journal.toPath())));
                assertEquals(2, evidence.status(storage).getRetention());
                assertEquals(2, evidence.history(storage).size());
            } finally {
                Files.deleteIfExists(blockedTemporaryPath.toPath());
            }

            evidence.retain(storage, 1);
            assertEquals(1, evidence.status(storage).getRetention());
            assertTrue(evidence.status(storage).getHasRecords());
            assertEquals(1, evidence.history(storage).size());
            evidence.append(storage, posture);
            assertEquals(1, evidence.history(storage).size());
            assertEquals(4L, evidence.history(storage).get(0).getSequence());

            evidence.retain(storage, 2);
            evidence.append(storage, posture, DeepSentinelEvidence.ContainmentObservation.SUSPENDED);
            byte[] containmentExport = evidence.signedExport(storage);
            assertEquals(DeepSentinelEvidence.ContainmentObservation.SUSPENDED,
                    evidence.history(storage).get(1).getContainment());

            byte[] intact = Files.readAllBytes(journal.toPath());
            try {
                evidence.eraseHistory(storage, () -> false);
                fail("Deletion must require an active owner session");
            } catch (Exception expected) {
                assertTrue(Arrays.equals(intact, Files.readAllBytes(journal.toPath())));
            }
            evidence.eraseHistory(storage, () -> true);
            assertTrue(evidence.history(storage).isEmpty());
            assertNull(evidence.signedExport(storage));
            assertEquals(2, evidence.status(storage).getRetention());
            evidence.append(storage, posture);
            assertEquals(1L, evidence.history(storage).get(0).getSequence());

            byte[] altered = Files.readAllBytes(journal.toPath());
            altered[altered.length - 1] ^= 1;
            Files.write(journal.toPath(), altered);
            try {
                evidence.append(storage, posture);
                fail("Modified ciphertext was accepted");
            } catch (Exception expected) {
                assertTrue(expected instanceof GeneralSecurityException);
                assertTrue(java.util.Arrays.equals(altered, Files.readAllBytes(journal.toPath())));
            }
            if ("ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE)) {
                Files.write(new File(app.getCacheDir(), "ci-blackbox-first.json").toPath(), firstExport);
                Files.write(new File(app.getCacheDir(), "ci-blackbox-retained.json").toPath(), retainedExport);
                Files.write(new File(app.getCacheDir(), "ci-blackbox-containment.json").toPath(), containmentExport);
                Files.write(new File(app.getCacheDir(), "ci-blackbox-key-id").toPath(),
                        DeviceIdentity.keyId().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
        } finally {
            Files.deleteIfExists(journal.toPath());
            Files.deleteIfExists(directory.toPath());
        }
    }
}
