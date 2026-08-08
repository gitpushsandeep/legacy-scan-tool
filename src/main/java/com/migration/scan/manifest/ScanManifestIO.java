package com.migration.scan.manifest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads/writes scan-manifest.json. No LLM involved anywhere in this class. */
public final class ScanManifestIO {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private ScanManifestIO() {}

    public static void write(ScanManifest manifest, Path outputPath) throws IOException {
        Files.createDirectories(outputPath.getParent());
        MAPPER.writeValue(outputPath.toFile(), manifest);
    }

    public static ScanManifest read(Path inputPath) throws IOException {
        return MAPPER.readValue(inputPath.toFile(), ScanManifest.class);
    }

    public static boolean exists(Path manifestPath) {
        return Files.isRegularFile(manifestPath);
    }
}
