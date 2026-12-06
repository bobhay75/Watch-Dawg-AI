package com.bobsome1.watchdawg.sensor

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class NetGuardPolicyTrustTest {
    @Test
    fun acceptsOnlyCanonicalP256PublicKeysAndPositivePolicyRevisions() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val publicKey = generator.generateKeyPair().public.encoded
        val encoded = Base64.getEncoder().encodeToString(publicKey)
        val enrollment = NetGuardPolicyTrust.parse(encoded, 42L)
        assertArrayEquals(publicKey, enrollment.key.encoded)
        assertEquals(DeviceIdentity.sha256Hex(publicKey), enrollment.fingerprint)
        assertEquals(42L, enrollment.minimumRevision)

        assertThrows(IllegalArgumentException::class.java) { NetGuardPolicyTrust.parse(encoded, 0L) }
        assertThrows(IllegalArgumentException::class.java) { NetGuardPolicyTrust.parse("!", 42L) }
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val otherCurve = Base64.getEncoder().encodeToString(generator.generateKeyPair().public.encoded)
        assertThrows(IllegalArgumentException::class.java) { NetGuardPolicyTrust.parse(otherCurve, 42L) }
    }
}
