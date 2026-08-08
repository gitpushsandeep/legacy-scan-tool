package com.migration.scan.encoding;

import com.ibm.icu.text.CharsetDetector;
import com.ibm.icu.text.CharsetMatch;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Encoding detection and verification, Steps E1 and E5.
 *
 * Steps E1 (detect) and E5 (verify no U+FFFD) are deterministic byte-level
 * checks, done directly via ICU4J's CharsetDetector.
 *
 * Steps E3/E4 (write test data / generated class in matching encoding) stay
 * where they belong: in the GENERATE step's responsibility, since they
 * depend on what's being generated, not on what's being scanned. They are
 * not reimplemented here.
 */
public final class EncodingDetector {

    public record DetectionResult(String encoding, double confidence, String method, boolean bomPresent) {}

    public DetectionResult detect(Path file) throws IOException {
        byte[] raw = Files.readAllBytes(file);

        // Step E1, priority 1: BOM check
        if (raw.length >= 3 && (raw[0] & 0xFF) == 0xEF && (raw[1] & 0xFF) == 0xBB && (raw[2] & 0xFF) == 0xBF) {
            return new DetectionResult("UTF-8", 1.0, "BOM", true);
        }
        if (raw.length >= 2 && (raw[0] & 0xFF) == 0xFF && (raw[1] & 0xFF) == 0xFE) {
            return new DetectionResult("UTF-16LE", 1.0, "BOM", true);
        }
        if (raw.length >= 2 && (raw[0] & 0xFF) == 0xFE && (raw[1] & 0xFF) == 0xFF) {
            return new DetectionResult("UTF-16BE", 1.0, "BOM", true);
        }

        // Step E1, priority 3: chardet/ICU4J on first 8192 bytes
        byte[] sample = raw.length > 8192 ? java.util.Arrays.copyOf(raw, 8192) : raw;
        CharsetDetector detector = new CharsetDetector();
        detector.setText(sample);
        CharsetMatch match = detector.detect();

        if (match == null) {
            return fallbackByFileType(file);
        }

        double confidence = match.getConfidence() / 100.0;
        if (confidence >= 0.80) {
            return new DetectionResult(match.getName(), confidence, "chardet", false);
        } else if (confidence >= 0.50) {
            return new DetectionResult(match.getName(), confidence, "chardet-inferred", false);
        } else {
            return new DetectionResult("UTF-8", confidence, "chardet-low-confidence-default", false);
        }
    }

    private DetectionResult fallbackByFileType(Path file) {
        String name = file.getFileName().toString();
        if (name.endsWith(".properties")) return new DetectionResult("ISO-8859-1", 0.5, "file-type-fallback", false);
        return new DetectionResult("UTF-8", 0.5, "file-type-fallback", false);
    }

    public String readWithDetectedEncoding(Path file) throws IOException {
        DetectionResult result = detect(file);
        byte[] raw = Files.readAllBytes(file);
        return new String(raw, Charset.forName(result.encoding()));
    }

    /**
     * Step E5: verify no replacement character leaked into a generated file.
     *
     * FIX (post-review): this class previously only scanned the first 1000
     * bytes as a speed heuristic, but that means corruption anywhere past
     * the first ~330 characters of a generated test file goes undetected,
     * which defeats the point of the check for anything but the shortest
     * files. Generated test classes
     * are typically small (tens of lines), so scanning the whole file costs
     * nothing meaningful and is strictly more correct; there is no reason
     * to keep an arbitrary truncation on a correctness gate.
     */
    public boolean containsReplacementCharacter(Path generatedFile) throws IOException {
        byte[] raw = Files.readAllBytes(generatedFile);
        for (int i = 0; i + 2 < raw.length; i++) {
            if ((raw[i] & 0xFF) == 0xEF && (raw[i + 1] & 0xFF) == 0xBF && (raw[i + 2] & 0xFF) == 0xBD) {
                return true; // U+FFFD in UTF-8
            }
        }
        return false;
    }
}
