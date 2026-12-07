import java.io.InputStream;
import java.security.CodeSigner;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

class VerifyBundleSigner {
    public static void main(String[] args) throws Exception {
        if (args.length != 2 || !args[1].matches("[a-f0-9]{64}")) {
            throw new IllegalArgumentException("Expected an App Bundle path and SHA-256 certificate pin");
        }
        var names = new HashSet<String>();
        var digest = MessageDigest.getInstance("SHA-256");
        // JarFile authenticates each entry only after its entire contents are read.
        try (var bundle = new JarFile(args[0], true)) {
            var entries = bundle.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!names.add(entry.getName())) {
                    throw new SecurityException("Bundle contains duplicate archive entries");
                }
                if (entry.isDirectory() || isSignatureMetadata(entry.getName())) {
                    continue;
                }
                try (InputStream input = bundle.getInputStream(entry)) {
                    input.transferTo(java.io.OutputStream.nullOutputStream());
                }
                CodeSigner[] signers = entry.getCodeSigners();
                if (signers == null || signers.length != 1) {
                    throw new SecurityException("Bundle entry must have one verified signer: " + entry.getName());
                }
                var signingCert = (X509Certificate) signers[0].getSignerCertPath().getCertificates().get(0);
                if (signingCert.getSubjectX500Principal().getName().matches(
                        "(?i)(?:.*,)?CN=Android Debug(?:,.*)?")) {
                    throw new SecurityException("The Android Debug certificate is reserved for test bundles");
                }
                String actual = HexFormat.of().formatHex(digest.digest(signingCert.getEncoded()));
                if (!args[1].equals(actual)) {
                    throw new SecurityException("Bundle signer does not match the approved certificate");
                }
            }
        }
        if (!names.containsAll(Set.of("BundleConfig.pb", "base/manifest/AndroidManifest.xml"))) {
            throw new SecurityException("Archive is missing required App Bundle files");
        }
        System.out.println("App Bundle signatures match the approved certificate");
    }

    private static boolean isSignatureMetadata(String name) {
        String path = name.toUpperCase(Locale.ROOT);
        if (!path.startsWith("META-INF/")) {
            return false;
        }
        String file = path.substring("META-INF/".length());
        return !file.contains("/") && (file.equals("MANIFEST.MF") || file.endsWith(".SF")
                || file.endsWith(".RSA") || file.endsWith(".DSA") || file.endsWith(".EC"));
    }
}
