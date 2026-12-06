package com.bobsome1.watchdawg.sensor;

import android.content.Context;
import android.content.ContextWrapper;
import android.test.InstrumentationTestCase;
import android.util.Base64;

import org.json.JSONObject;

import java.io.File;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.Signature;

@SuppressWarnings("deprecation")
public final class DeepSentinelEvidenceDeviceTest extends InstrumentationTestCase {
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
            evidence.append(storage, posture, 2);
            evidence.append(storage, posture, 2);
            evidence.append(storage, posture, 2);
            assertEquals(2L, evidence.history(storage).get(0).getSequence());

            JSONObject envelope = new JSONObject(new String(
                    evidence.signedExport(storage), java.nio.charset.StandardCharsets.UTF_8));
            Signature signature = Signature.getInstance(DeviceIdentity.ALGORITHM);
            signature.initVerify(DeviceIdentity.publicKey());
            signature.update(Base64.decode(envelope.getString("signed_payload"), Base64.NO_WRAP));
            assertTrue(signature.verify(Base64.decode(envelope.getString("signature"), Base64.NO_WRAP)));

            byte[] altered = Files.readAllBytes(journal.toPath());
            altered[altered.length - 1] ^= 1;
            Files.write(journal.toPath(), altered);
            try {
                evidence.append(storage, posture, 2);
                fail("Modified ciphertext was accepted");
            } catch (Exception expected) {
                assertTrue(expected instanceof GeneralSecurityException);
                assertTrue(java.util.Arrays.equals(altered, Files.readAllBytes(journal.toPath())));
            }
        } finally {
            Files.deleteIfExists(journal.toPath());
            Files.deleteIfExists(directory.toPath());
        }
    }
}
