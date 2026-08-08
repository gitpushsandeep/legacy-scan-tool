package com.migration.scan.pass10;

import java.util.ArrayList;
import java.util.List;

/**
 * Pass 10: complexity tier scoring.
 *
 * This is five lines of arithmetic. There is no ambiguity, no judgment, and
 * re-deriving it via LLM reasoning cannot produce a MORE correct answer than
 * just running the function - only a slower, non-free one.
 */
public final class ComplexityTierClassifier {

    public record Inputs(
            int daoClassCount,
            int maxMethodsPerDaoClass,
            int crossSchemaDaoCount,
            int proprietaryDatamanagerBeanCount,
            int asfPageBeanCount,
            int oraclePatternCount,
            int encodingMixedFileCount,
            int connectByCount,
            int plsqlPackageCallCount,
            int externalHighRiskDatasourceCount,
            int dynamicSqlFindingCount
    ) {}

    public record Result(String tier, List<String> drivers) {}

    public Result classify(Inputs in) {
        int simple = 0, moderate = 0, complex = 0;
        List<String> drivers = new ArrayList<>();

        // FIX (post-review): every other condition below records WHY it
        // fired into `drivers`; this one previously didn't, which meant
        // a manifest could show tier=moderate/complex driven entirely by
        // DAO count with no driver explaining it - the one silent vote
        // among otherwise self-documenting ones.
        if (in.daoClassCount() <= 15) {
            simple++;
        } else if (in.daoClassCount() <= 40) {
            moderate++;
            drivers.add("dao_class_count:16-40");
        } else {
            complex++;
            drivers.add("dao_class_count>40");
        }

        // v4.8.1 correction: pilot found a 5-method DAO misfiled as "simple",
        // which suppressed edge-case generation and branch coverage
        // (Pass 15). A class with several methods is never simple.
        //
        // FIX (post-review): this used to add a single moderate vote, same
        // weight as every other weak signal below - but the tier decision
        // requires TWO moderate votes to escalate past "simple", so this
        // condition firing alone (the exact v4.8.1 pilot scenario, with
        // nothing else in the inputs) still came out "simple", silently
        // reintroducing the bug this comment says was fixed. +2 makes this
        // specific condition sufficient on its own, matching "never simple"
        // as stated, while leaving every other weak signal's need to combine
        // with something else unchanged.
        if (in.maxMethodsPerDaoClass() >= 3) { moderate += 2; drivers.add("max_methods_per_dao_class>=3"); }
        if (in.maxMethodsPerDaoClass() >= 8) { complex++; drivers.add("max_methods_per_dao_class>=8"); }

        if (in.crossSchemaDaoCount() > 0) { moderate++; drivers.add("cross_schema_daos"); }
        if (in.proprietaryDatamanagerBeanCount() > 0) { complex++; drivers.add("proprietary_datamanager_beans"); }
        if (in.asfPageBeanCount() > 0) { complex++; drivers.add("asf_page_beans"); }
        if (in.oraclePatternCount() > 50) { moderate++; drivers.add("oracle_pattern_count>50"); }
        if (in.encodingMixedFileCount() > 0) { moderate++; drivers.add("encoding_mixed_files"); }
        if (in.connectByCount() > 0) { complex++; drivers.add("connect_by_count"); }
        if (in.plsqlPackageCallCount() > 0) { complex++; drivers.add("plsql_package_calls"); }

        // FIX (post-review): a live Oracle datasource URL/driver class found
        // in .properties/.yaml/.xml config (ExternalSqlResolver) previously
        // never reached this classifier at all - only in-code Oracle SQL
        // pattern counts did. A concrete Oracle connection string is
        // unambiguous, concrete migration work (it always needs to become
        // an Azure SQL connection), so - like max_methods_per_dao_class>=3
        // above - a single occurrence is weighted to be decisive on its own
        // rather than needing to combine with another weak signal.
        if (in.externalHighRiskDatasourceCount() > 0) {
            moderate += 2;
            drivers.add("external_oracle_datasource_config_found");
        }

        // Pass 12: dynamic SQL/JPQL/HQL construction (StringBuilder
        // concatenation, format/formatted/join, Criteria/Specification
        // building, or a value handed to a sink that this tool could only
        // trace back to an unresolved ResourceBundle/Properties lookup).
        // Weighted like cross_schema_daos - a single occurrence alone isn't
        // decisive, but it needs to combine with another signal to escalate,
        // since some of these are low-risk (e.g. one String.join on a fixed
        // column list) and this tool cannot yet tell those apart from a
        // genuinely unbounded WHERE-clause builder.
        if (in.dynamicSqlFindingCount() > 0) {
            moderate++;
            drivers.add("dynamic_sql_construction_detected");
        }

        String tier = complex > 0 ? "complex" : (moderate > 1 ? "moderate" : "simple");
        return new Result(tier, drivers);
    }

    /** Module-load gate table by complexity tier. */
    public List<String> recommendedModuleLoad(String tier) {
        return switch (tier) {
            case "simple" -> List.of("00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "22");
            case "moderate" -> List.of("00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "18", "22");
            default -> List.of("ALL");
        };
    }
}
