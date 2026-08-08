package com.migration.scan.fingerprint;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.FileTime;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class SourceFingerprintTest {

    @Test
    void sameContentProducesSameFingerprint(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("A.java"), "class A {}");
        String first = SourceFingerprint.compute(dir, List.of(dir));
        String second = SourceFingerprint.compute(dir, List.of(dir));
        assertEquals(first, second, "Fingerprint must be deterministic across repeated runs with no changes");
    }

    @Test
    void changingFileContentChangesTheFingerprint(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("A.java");
        Files.writeString(file, "class A {}");
        String before = SourceFingerprint.compute(dir, List.of(dir));

        Files.writeString(file, "class A { void m() {} }");
        String after = SourceFingerprint.compute(dir, List.of(dir));

        assertNotEquals(before, after, "Content change must invalidate the manifest gate");
    }

    @Test
    void gateReportsCurrentWhenFingerprintMatchesStoredValue(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("A.java"), "class A {}");
        String fingerprint = SourceFingerprint.compute(dir, List.of(dir));

        var result = SourceFingerprint.check(dir, List.of(dir), fingerprint);
        assertTrue(result.manifestIsCurrent(), "Gate should skip re-scan when stored fingerprint matches");
    }

    @Test
    void gateReportsStaleWhenNoStoredFingerprintExists(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("A.java"), "class A {}");
        var result = SourceFingerprint.check(dir, List.of(dir), null);
        assertFalse(result.manifestIsCurrent(), "Absent manifest must never be treated as current");
    }

    @Test
    void fingerprintIsIndependentOfAbsoluteCheckoutLocation(@TempDir Path checkoutA, @TempDir Path checkoutB) throws IOException {
        // Regression test for the bug flagged in review: the original
        // implementation hashed the absolute path, so two identical
        // checkouts at different filesystem locations (e.g. two CI runners,
        // or a fresh clone vs. an existing one) produced different
        // fingerprints even with byte-identical content. That defeated the
        // "MANIFEST_CURRENT, zero tokens spent" fast path outside a single
        // developer's untouched local clone.
        Files.writeString(checkoutA.resolve("A.java"), "class A { void m() {} }");
        Files.writeString(checkoutB.resolve("A.java"), "class A { void m() {} }");

        String fingerprintA = SourceFingerprint.compute(checkoutA, List.of(checkoutA));
        String fingerprintB = SourceFingerprint.compute(checkoutB, List.of(checkoutB));

        assertEquals(fingerprintA, fingerprintB,
                "Identical content at different absolute paths must produce the same fingerprint");
    }

    @Test
    void fingerprintIsIndependentOfMtime(@TempDir Path dir) throws IOException {
        // Regression test: git checkout resets mtimes to checkout time, not
        // original commit time, so a size+mtime fingerprint would change on
        // every fresh CI clone of an unchanged repo. Content hash must not
        // depend on mtime at all.
        Path file = dir.resolve("A.java");
        Files.writeString(file, "class A {}");
        String before = SourceFingerprint.compute(dir, List.of(dir));

        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        String after = SourceFingerprint.compute(dir, List.of(dir));

        assertEquals(before, after, "Touching only mtime, with unchanged content, must not change the fingerprint");
    }
}
