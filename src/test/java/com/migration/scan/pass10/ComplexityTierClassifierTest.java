package com.migration.scan.pass10;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ComplexityTierClassifierTest {

    private final ComplexityTierClassifier classifier = new ComplexityTierClassifier();

    @Test
    void smallEaiWithFewMethodsIsSimple() {
        var result = classifier.classify(new ComplexityTierClassifier.Inputs(
                10, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0));
        assertEquals("simple", result.tier());
    }

    @Test
    void fiveMethodDaoInSmallEaiIsNeverSimple_regressionForV481PilotBug() {
        // This is the exact case the v4.8.1 changelog says was
        // misfiled as "simple" before the fix, suppressing
        // edge-case and branch-coverage generation. Pinning it here means
        // that regression cannot silently reappear in a future refactor.
        var result = classifier.classify(new ComplexityTierClassifier.Inputs(
                10, 5, 0, 0, 0, 5, 0, 0, 0, 0, 0));
        assertNotEquals("simple", result.tier());
        assertTrue(result.drivers().contains("max_methods_per_dao_class>=3"));
    }

    @Test
    void daoClassCountTierVoteRecordsADriver() {
        // Regression test: this was the one condition in classify() that
        // voted toward a tier without recording why in `drivers` - every
        // other condition already did.
        var result = classifier.classify(new ComplexityTierClassifier.Inputs(
                50, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0));
        assertEquals("complex", result.tier());
        assertTrue(result.drivers().contains("dao_class_count>40"));
    }

    @Test
    void proprietaryDataManagerBeanForcesComplex() {
        var result = classifier.classify(new ComplexityTierClassifier.Inputs(
                8, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0));
        assertEquals("complex", result.tier());
    }

    @Test
    void externalOracleDatasourceConfigAloneIsNeverSimple() {
        // Coverage gap: a live jdbc:oracle:... URL or oracle.jdbc.OracleDriver
        // found in .properties/.yaml/.xml config is unambiguous migration
        // work, but only in-code Oracle SQL pattern counts used to reach this
        // classifier at all - an Oracle-datasource-only project (no risky SQL
        // constructs in Java source) would have scored "simple".
        var result = classifier.classify(new ComplexityTierClassifier.Inputs(
                5, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0));
        assertNotEquals("simple", result.tier());
        assertTrue(result.drivers().contains("external_oracle_datasource_config_found"));
    }

    @Test
    void dynamicSqlFindingAloneIsNotSufficientButCombinesWithOtherSignals() {
        // Pass 12: a single dynamic-SQL construction site is a moderate vote,
        // same weight as cross_schema_daos - not decisive alone (needs a
        // second signal), but never silently invisible to the tier either.
        var alone = classifier.classify(new ComplexityTierClassifier.Inputs(
                5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1));
        assertEquals("simple", alone.tier());
        assertTrue(alone.drivers().contains("dynamic_sql_construction_detected"));

        var combined = classifier.classify(new ComplexityTierClassifier.Inputs(
                5, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1));
        assertNotEquals("simple", combined.tier());
    }

    @Test
    void recommendedModuleLoadForSimpleTierSkipsHeavyModules() {
        var modules = classifier.recommendedModuleLoad("simple");
        assertFalse(modules.contains("20")); // dual-connection seeding
        assertFalse(modules.contains("21")); // proprietary datamanager
    }
}
