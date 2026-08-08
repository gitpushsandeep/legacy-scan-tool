package com.migration.scan.pass13;

import java.util.*;

/**
 * Pass 13. Set-membership check against analysis.json's declared
 * pci_db_identifiers - no reasoning, no inference. A second Oracle
 * datasource with no declared identifier produces a pci_db_warning for a
 * HUMAN to resolve - never guessed.
 */
public final class PciDbDetector {

    public record AnalysisPciIdentifiers(
            Set<String> datasourceNames, Set<String> jndiNames,
            Set<String> connectionStringMarkers, Set<String> configKeys) {}

    public enum Scope { IN_SCOPE, PCI_DB_EXCLUDED }

    public record ClassificationResult(Scope scope, String matchedIdentifier) {}

    public ClassificationResult classify(String resolvedDatasourceOrJndi, AnalysisPciIdentifiers ids) {
        if (ids.datasourceNames().contains(resolvedDatasourceOrJndi)
                || ids.jndiNames().contains(resolvedDatasourceOrJndi)
                || ids.configKeys().contains(resolvedDatasourceOrJndi)) {
            return new ClassificationResult(Scope.PCI_DB_EXCLUDED, resolvedDatasourceOrJndi);
        }
        for (String marker : ids.connectionStringMarkers()) {
            if (resolvedDatasourceOrJndi.contains(marker)) {
                return new ClassificationResult(Scope.PCI_DB_EXCLUDED, marker);
            }
        }
        return new ClassificationResult(Scope.IN_SCOPE, null);
    }

    /**
     * Called when a second Oracle datasource is found but matches nothing in
     * analysis.json: do NOT guess, FLAG. This method returns the warning
     * text; ScanCli surfaces it and the pipeline BLOCKS test generation for
     * that datasource until a human confirms.
     */
    public String warningFor(String unrecognizedDatasource) {
        return "Second Oracle datasource '" + unrecognizedDatasource + "' detected but not declared in "
                + "analysis.json pci_db_identifiers. Confirm with team: PCI DB (exclude) or in-scope secondary app DB?";
    }
}
