package com.migration.scan.fingerprint;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Pass 0 - the gate that did NOT exist in the original architecture.
 *
 * source_fingerprint is "SHA-256 over sorted source paths + sizes + mtimes".
 * The 15 scan passes previously ran unconditionally on every invocation -
 * nothing wired the fingerprint check in as an actual entry gate.
 *
 * This class IS that gate. ScanCli calls it before running any pass.
 * Match -> zero passes run, existing manifest is reused, near-zero cost.
 * Mismatch/absent -> full scan runs, manifest is regenerated with the new hash.
 *
 * FIX (post-review): the first version of this class hashed the absolute
 * path plus size+mtime. That is not portable: an absolute path differs
 * between any two checkouts/workspaces, and `git checkout` resets mtimes
 * to the checkout time rather than preserving the original commit time -
 * so a fresh CI clone of an UNCHANGED repo would still compute a different
 * fingerprint every time, permanently defeating the reuse path this class
 * exists to provide. Fixed by hashing (path relative to projectRoot) +
 * (SHA-256 of the file's own content) instead. This is strictly more
 * correct than a size+mtime proxy - it detects real content changes and
 * nothing else - and it depends on nothing outside the repository itself.
 *
 * FIX (post-review, part 2): that content-hash fix reads and hashes the FULL
 * bytes of every scannable file - including .jar files - on every single
 * invocation, even the "should be near-zero cost" MANIFEST_CURRENT check
 * itself. WEB-INF/lib in a real legacy webapp can be dozens of vendored
 * jars totaling tens of MB; hashing all of it just to decide whether to
 * skip the scan defeats the "near-zero cost" claim above. Jars are vendor
 * binaries that are essentially never hand-edited in place, so they are
 * fingerprinted by (name|size) instead of full content - still correctly
 * invalidates the gate the moment a jar is added/removed/replaced with a
 * different-sized build, at a fraction of the I/O cost. Every other
 * scannable file type (actual project source/config) still gets a full
 * content hash, since those genuinely are hand-edited and size alone would
 * miss a same-size content change.
 */
public final class SourceFingerprint {

    private SourceFingerprint() {}

    /**
     * Computes SHA-256 over the sorted list of "relativePath|contentSha256"
     * for every .java, .xml, .properties, and .sql file under the given
     * roots. Sorted order guarantees the same hash regardless of
     * filesystem iteration order or which developer's machine ran it.
     * Paths are relativized against projectRoot so the hash is identical
     * across different checkout locations and machines.
     */
    public static String compute(Path projectRoot, List<Path> sourceRoots) throws IOException {
        List<String> entries;
        try (Stream<Path> combined = sourceRoots.stream()
                .flatMap(root -> {
                    try {
                        return Files.walk(root);
                    } catch (IOException e) {
                        throw new RuntimeException(e);
                    }
                })) {
            entries = combined
                    .filter(Files::isRegularFile)
                    .filter(SourceFingerprint::isScannableFile)
                    .map(p -> describeFile(projectRoot, p))
                    .sorted()
                    .collect(Collectors.toList());
        }

        String joined = String.join("\n", entries);
        return sha256Hex(joined.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean isScannableFile(Path p) {
        String name = p.getFileName().toString();
        // Kept in sync with every file type ScanCli's passes actually read:
        // Java source (pass4/5), XML/properties/yaml (pass6, external SQL +
        // datasource config), sql/bat/txt (pass6, standalone scripts), jar
        // (pass3, inventory), gradle (pass2, dependency declarations).
        return name.endsWith(".java") || name.endsWith(".xml")
                || name.endsWith(".properties") || name.endsWith(".sql")
                || name.endsWith(".hbm.xml") || name.endsWith(".jar")
                || name.endsWith(".yaml") || name.endsWith(".yml")
                || name.endsWith(".bat") || name.endsWith(".txt")
                || name.endsWith(".gradle");
    }

    private static String describeFile(Path projectRoot, Path p) {
        String relativePath = projectRoot.relativize(p).toString().replace('\\', '/');
        try {
            if (relativePath.endsWith(".jar")) {
                long size = Files.size(p);
                return relativePath + "|size:" + size;
            }
            byte[] content = Files.readAllBytes(p);
            String contentHash = sha256Hex(content);
            return relativePath + "|" + contentHash;
        } catch (IOException e) {
            // A file that cannot be read is itself a fingerprint-relevant
            // fact (e.g. permissions changed) - encode the failure rather
            // than silently excluding the file from the hash.
            return relativePath + "|UNREADABLE";
        }
    }

    private static String sha256Hex(byte[] input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input);
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /** Result of comparing a freshly computed fingerprint against a stored manifest's hash. */
    public record GateResult(boolean manifestIsCurrent, String freshFingerprint) {}

    public static GateResult check(Path projectRoot, List<Path> sourceRoots, String storedFingerprint) throws IOException {
        String fresh = compute(projectRoot, sourceRoots);
        boolean current = storedFingerprint != null && storedFingerprint.equals(fresh);
        return new GateResult(current, fresh);
    }
}
