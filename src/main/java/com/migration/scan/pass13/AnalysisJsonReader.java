package com.migration.scan.pass13;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Reads the `pci_db_identifiers` object from analysis.json (the same file
 * ScanCli already requires as a Gate-1 prerequisite) into
 * PciDbDetector.AnalysisPciIdentifiers.
 *
 * analysis.json's exact schema is owned upstream, not this repo, so this reads
 * defensively: a missing pci_db_identifiers block, or any field inside it
 * that is absent or not an array of strings, yields an empty set for that
 * category rather than failing the scan. An empty/absent declaration is the
 * SAFE default here - it means "nothing declared PCI", which routes every
 * Oracle datasource found through PciDbDetector's own "second unrecognized
 * datasource -> flag for a human" rule instead of ever silently excluding
 * something that was never actually confirmed PCI.
 */
public final class AnalysisJsonReader {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private AnalysisJsonReader() {}

    public static PciDbDetector.AnalysisPciIdentifiers readPciDbIdentifiers(Path analysisJsonPath) throws IOException {
        JsonNode root = MAPPER.readTree(analysisJsonPath.toFile());
        JsonNode pci = root.path("pci_db_identifiers");
        return new PciDbDetector.AnalysisPciIdentifiers(
                readStringSet(pci, "datasource_names"),
                readStringSet(pci, "jndi_names"),
                readStringSet(pci, "connection_string_markers"),
                readStringSet(pci, "config_keys"));
    }

    private static Set<String> readStringSet(JsonNode parent, String field) {
        Set<String> result = new LinkedHashSet<>();
        JsonNode arr = parent.path(field);
        if (arr.isArray()) {
            for (JsonNode n : arr) {
                if (n.isTextual()) result.add(n.asText());
            }
        }
        return result;
    }
}
